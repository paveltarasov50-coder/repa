from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from ..config import Settings
from ..integrations.mikrotik import MikroTikClient
from ..integrations.suricata import SuricataReader
from ..integrations.telegram import TelegramNotifier
from ..models import AlertEvent, AppState, BlockedIP, IgnoreRule
from .filters import dedupe_alerts, determine_target, ip_in_whitelist, parse_event_timestamp, sanitize_text, should_process_event


LOGGER = logging.getLogger(__name__)


@dataclass
class ProcessResult:
    processed: int = 0
    blocked: int = 0
    skipped: int = 0


class RuntimeService:
    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker,
        mikrotik: MikroTikClient | None = None,
        telegram: TelegramNotifier | None = None,
        suricata_reader: SuricataReader | None = None,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.mikrotik = mikrotik or MikroTikClient(settings)
        self.telegram = telegram or TelegramNotifier(settings)
        self.suricata_reader = suricata_reader or SuricataReader(settings)

    def reload_config(self) -> None:
        with self.session_factory() as session:
            self._sync_ignore_rules(session)
            session.commit()

    def run_worker_cycle(self) -> ProcessResult:
        with self.session_factory() as session:
            self._sync_ignore_rules(session)
            self._check_router_reboot(session)
            offset = self._get_offset(session)
            events, new_offset = self.suricata_reader.read_from_offset(offset)
            unique_events = dedupe_alerts(events)
            ignore_rules = self._get_ignore_rules(session)
            result = ProcessResult(processed=len(unique_events))
            for event in unique_events:
                blocked = self._handle_event(session, event, ignore_rules)
                if blocked:
                    result.blocked += 1
                else:
                    result.skipped += 1
            self._set_state(session, "worker.last_offset", str(new_offset))
            self._set_state(session, "worker.last_run_at", datetime.now(UTC).isoformat())
            self._set_state(session, "worker.last_error", "")
            session.commit()
            return result

    def resync_blocks(self) -> int:
        with self.session_factory() as session:
            count = self._resync_blocks(session)
            self._set_state(session, "worker.last_resync_at", datetime.now(UTC).isoformat())
            session.commit()
            return count

    def list_blocked_ips(self, session: Session) -> list[BlockedIP]:
        return session.scalars(select(BlockedIP).order_by(BlockedIP.last_seen_at.desc())).all()

    def list_alerts(self, session: Session, limit: int = 100) -> list[AlertEvent]:
        return session.scalars(select(AlertEvent).order_by(AlertEvent.created_at.desc()).limit(limit)).all()

    def get_status(self, session: Session) -> dict:
        blocked_count = session.scalar(select(func.count()).select_from(BlockedIP)) or 0
        alert_count = session.scalar(select(func.count()).select_from(AlertEvent)) or 0
        return {
            "status": "ok",
            "worker_last_offset": int(self._get_state(session, "worker.last_offset", "0")),
            "worker_last_run_at": self._parse_optional_datetime(self._get_state(session, "worker.last_run_at", "")),
            "worker_last_error": self._empty_to_none(self._get_state(session, "worker.last_error", "")),
            "blocked_ip_count": blocked_count,
            "alert_event_count": alert_count,
        }

    def create_manual_block(self, session: Session, payload) -> BlockedIP:
        now = datetime.now(UTC)
        block = session.scalar(select(BlockedIP).where(BlockedIP.ip_address == payload.ip_address))
        if block:
            block.last_seen_at = now
            block.block_count += 1
            block.comment = payload.comment
            block.active = True
            block.last_action = "manual_blocked"
        else:
            block = BlockedIP(
                ip_address=payload.ip_address,
                source_ip=payload.source_ip,
                target_port=payload.target_port,
                protocol=payload.protocol,
                comment=payload.comment,
                signature_id=payload.signature_id,
                signature=payload.signature,
                category=payload.category,
                severity=payload.severity,
                first_seen_at=now,
                last_seen_at=now,
                block_count=1,
                active=True,
                last_action="manual_blocked",
            )
            session.add(block)
        self.mikrotik.ensure_block(
            ip_address=payload.ip_address,
            comment=payload.comment,
            source_ip=payload.source_ip,
            target_port=payload.target_port,
            protocol=payload.protocol,
        )
        session.flush()
        return block

    def delete_block(self, session: Session, ip_address: str) -> bool:
        block = session.scalar(select(BlockedIP).where(BlockedIP.ip_address == ip_address))
        if not block:
            return False
        self.mikrotik.remove_block(ip_address)
        block.active = False
        block.last_action = "unblocked"
        block.last_seen_at = datetime.now(UTC)
        session.flush()
        return True

    def _handle_event(self, session: Session, event: dict, ignore_rules: list[dict[str, str]]) -> bool:
        should_process, reason = should_process_event(
            event=event,
            severity_levels=self.settings.suricata_severity_levels,
            listen_interfaces=self.settings.suricata_listen_interfaces,
            ignore_rules=ignore_rules,
        )
        if not should_process:
            self._record_event(session, event, None, None, "skipped", reason)
            return False

        target_ip, target_port, protocol = determine_target(event, self.settings.whitelist_ips)
        if ip_in_whitelist(target_ip, self.settings.whitelist_ips):
            self._record_event(session, event, target_ip, target_port, "skipped", "target_whitelisted")
            return False

        alert = event.get("alert", {})
        comment = self._build_comment(event, target_port)
        blocked = self.mikrotik.ensure_block(
            ip_address=target_ip,
            comment=comment,
            source_ip=event.get("src_ip"),
            target_port=target_port,
            protocol=protocol,
        )
        if not blocked:
            self._record_event(session, event, target_ip, target_port, "error", "mikrotik_failed")
            return False

        block = session.scalar(select(BlockedIP).where(BlockedIP.ip_address == target_ip))
        timestamp = parse_event_timestamp(event.get("timestamp"))
        action_type = "UPDATED" if block and block.active else "BLOCKED"
        if block:
            block.last_seen_at = timestamp
            block.block_count += 1
            block.comment = comment
            block.active = True
            block.last_action = action_type.lower()
        else:
            block = BlockedIP(
                ip_address=target_ip,
                source_ip=event.get("src_ip"),
                target_port=target_port,
                protocol=protocol,
                comment=comment,
                signature_id=alert.get("signature_id"),
                signature=alert.get("signature"),
                category=alert.get("category"),
                severity=alert.get("severity"),
                first_seen_at=timestamp,
                last_seen_at=timestamp,
                block_count=1,
                active=True,
                last_action=action_type.lower(),
            )
            session.add(block)
        session.flush()
        self._record_event(session, event, target_ip, target_port, action_type.lower(), None)
        self.telegram.send_alert(
            event=event,
            wanted_ip=target_ip,
            src_ip=event.get("src_ip"),
            wanted_port=target_port,
            action_type=action_type,
        )
        return True

    def _record_event(
        self,
        session: Session,
        event: dict,
        target_ip: str | None,
        target_port: int | None,
        action: str,
        reason: str | None,
    ) -> None:
        payload = json.dumps(event, ensure_ascii=True, sort_keys=True)
        event_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        existing = session.scalar(select(AlertEvent).where(AlertEvent.event_hash == event_hash))
        if existing:
            return
        alert = event.get("alert", {})
        model = AlertEvent(
            event_hash=event_hash,
            src_ip=event.get("src_ip"),
            dest_ip=event.get("dest_ip"),
            target_ip=target_ip,
            target_port=target_port,
            protocol=event.get("proto"),
            signature_id=alert.get("signature_id"),
            signature=alert.get("signature"),
            category=alert.get("category"),
            severity=alert.get("severity"),
            event_timestamp=parse_event_timestamp(event.get("timestamp")),
            action=action,
            reason=reason,
            raw_event=payload,
        )
        session.add(model)

    def _build_comment(self, event: dict, target_port: int | None) -> str:
        alert = event.get("alert", {})
        timestamp = parse_event_timestamp(event.get("timestamp")).strftime(self.settings.comment_time_format)
        signature = sanitize_text(alert.get("signature"))
        return (
            f"[{alert.get('gid', 'N/A')}:{alert.get('signature_id', 'N/A')}] "
            f"{signature} ::: Port:{target_port}/{event.get('proto', 'N/A')} ::: timestamp: {timestamp}"
        )

    def _sync_ignore_rules(self, session: Session) -> None:
        file_rules = self.suricata_reader.load_ignore_rules()
        existing = {rule.pattern: rule for rule in session.scalars(select(IgnoreRule)).all()}
        active_patterns = {rule["pattern"] for rule in file_rules}
        for rule in existing.values():
            if rule.pattern not in active_patterns:
                rule.enabled = False
        for parsed in file_rules:
            model = existing.get(parsed["pattern"])
            if model:
                model.rule_type = parsed["rule_type"]
                model.enabled = True
            else:
                session.add(IgnoreRule(pattern=parsed["pattern"], rule_type=parsed["rule_type"], enabled=True))

    def _get_ignore_rules(self, session: Session) -> list[dict[str, str]]:
        rows = session.scalars(select(IgnoreRule).where(IgnoreRule.enabled.is_(True))).all()
        return [{"pattern": row.pattern, "rule_type": row.rule_type} for row in rows]

    def _get_offset(self, session: Session) -> int:
        raw = self._get_state(session, "worker.last_offset", "")
        if raw:
            return int(raw)
        initial_offset = 0 if self.settings.worker_add_on_start else self.suricata_reader.get_initial_offset()
        self._set_state(session, "worker.last_offset", str(initial_offset))
        session.flush()
        return initial_offset

    def _check_router_reboot(self, session: Session) -> None:
        now = datetime.now(UTC)
        last_check_raw = self._get_state(session, "worker.last_uptime_check_at", "")
        last_check = self._parse_optional_datetime(last_check_raw)
        if last_check and (now - last_check).total_seconds() < self.settings.worker_uptime_check_interval_seconds:
            return

        current_uptime = self.mikrotik.fetch_uptime_seconds()
        self._set_state(session, "worker.last_uptime_check_at", now.isoformat())
        if current_uptime is None:
            return
        current_uptime = max(current_uptime, self.settings.worker_minimum_boot_seconds)
        previous_raw = self._get_state(session, "worker.last_router_uptime_seconds", "")
        previous_uptime = int(previous_raw) if previous_raw else 0
        self._set_state(session, "worker.last_router_uptime_seconds", str(current_uptime))
        if previous_uptime and current_uptime < previous_uptime:
            LOGGER.info("Router reboot detected: current=%s previous=%s", current_uptime, previous_uptime)
            count = self._resync_blocks(session)
            self.telegram.send_system_notification(
                f"Router reboot detected - restored {count} address list entries",
                "RESTORE",
            )

    def _resync_blocks(self, session: Session) -> int:
        active_blocks = session.scalars(select(BlockedIP).where(BlockedIP.active.is_(True))).all()
        count = 0
        for block in active_blocks:
            success = self.mikrotik.ensure_block(
                ip_address=block.ip_address,
                comment=block.comment,
                source_ip=block.source_ip,
                target_port=block.target_port,
                protocol=block.protocol,
            )
            if success:
                count += 1
        return count

    def _get_state(self, session: Session, key: str, default: str) -> str:
        state = session.get(AppState, key)
        return state.value if state else default

    def _set_state(self, session: Session, key: str, value: str) -> None:
        state = session.get(AppState, key)
        if state:
            state.value = value
        else:
            session.add(AppState(key=key, value=value))

    @staticmethod
    def _empty_to_none(value: str) -> str | None:
        return value or None

    @staticmethod
    def _parse_optional_datetime(value: str | None) -> datetime | None:
        if not value:
            return None
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            LOGGER.warning("Failed to parse stored datetime %s", value)
            return None
