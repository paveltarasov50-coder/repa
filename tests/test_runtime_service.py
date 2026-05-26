from pathlib import Path

from sqlalchemy.orm import sessionmaker

from mikrocata.config import Settings
from mikrocata.db import build_session_factory, init_db
from mikrocata.domain.services import RuntimeService
from mikrocata.models import AlertEvent, AppState, BlockedIP


class FakeMikroTik:
    def __init__(self):
        self.blocks = {}
        self.removed = []
        self.uptime_values = [3600]

    def ensure_block(self, ip_address, comment, source_ip=None, target_port=None, protocol=None):
        self.blocks[ip_address] = {
            "comment": comment,
            "source_ip": source_ip,
            "target_port": target_port,
            "protocol": protocol,
        }
        return True

    def remove_block(self, ip_address):
        self.removed.append(ip_address)
        self.blocks.pop(ip_address, None)
        return True

    def fetch_uptime_seconds(self):
        return self.uptime_values.pop(0) if self.uptime_values else 3600


class FakeTelegram:
    def __init__(self):
        self.alerts = []
        self.system = []

    def send_alert(self, **kwargs):
        self.alerts.append(kwargs)
        return True

    def send_system_notification(self, message, notification_type="SYSTEM"):
        self.system.append((notification_type, message))
        return True


class FakeSuricata:
    def __init__(self, events):
        self.events = list(events)
        self.initial_offset = 0
        self.ignore_rules = []

    def load_ignore_rules(self):
        return list(self.ignore_rules)

    def get_initial_offset(self):
        return self.initial_offset

    def read_from_offset(self, offset):
        return list(self.events), offset + len(self.events)


def build_settings(tmp_path: Path) -> Settings:
    return Settings(
        APP_DATABASE_URL=f"sqlite:///{tmp_path / 'test.db'}",
        APP_STATE_DIRECTORY=str(tmp_path),
        SURICATA_IGNORE_FILE=str(tmp_path / "ignore.rules"),
        TELEGRAM_ENABLED=False,
        MIKROTIK_ENABLED=True,
        WORKER_UPTIME_CHECK_INTERVAL_SECONDS=0,
    )


def build_service(tmp_path: Path, events):
    settings = build_settings(tmp_path)
    session_factory = build_session_factory(settings)
    init_db(session_factory)
    return RuntimeService(
        settings=settings,
        session_factory=session_factory,
        mikrotik=FakeMikroTik(),
        telegram=FakeTelegram(),
        suricata_reader=FakeSuricata(events),
    ), session_factory


def test_worker_blocks_alert_and_persists_history(tmp_path):
    event = {
        "event_type": "alert",
        "timestamp": "2026-05-26T12:34:56.000000+00:00",
        "src_ip": "203.0.113.5",
        "dest_ip": "192.168.1.10",
        "dest_port": 443,
        "src_port": 5555,
        "proto": "TCP",
        "in_iface": "tzsp0",
        "alert": {
            "severity": 1,
            "signature_id": 2100498,
            "gid": 1,
            "category": "Attempted User Privilege Gain",
            "signature": "Example alert",
        },
    }
    service, session_factory = build_service(tmp_path, [event])

    result = service.run_worker_cycle()

    assert result.blocked == 1
    with session_factory() as session:
        blocks = session.query(BlockedIP).all()
        alerts = session.query(AlertEvent).all()
        assert len(blocks) == 1
        assert blocks[0].ip_address == "203.0.113.5"
        assert len(alerts) == 1
        assert alerts[0].action == "blocked"


def test_repeat_alert_updates_existing_block_without_duplicate_row(tmp_path):
    event = {
        "event_type": "alert",
        "timestamp": "2026-05-26T12:34:56.000000+00:00",
        "src_ip": "203.0.113.5",
        "dest_ip": "192.168.1.10",
        "dest_port": 443,
        "src_port": 5555,
        "proto": "TCP",
        "in_iface": "tzsp0",
        "alert": {
            "severity": 1,
            "signature_id": 2100498,
            "gid": 1,
            "category": "Attempted User Privilege Gain",
            "signature": "Example alert",
        },
    }
    service, session_factory = build_service(tmp_path, [event])
    service.run_worker_cycle()
    service.suricata_reader.events = [dict(event, timestamp="2026-05-26T12:35:56.000000+00:00")]

    result = service.run_worker_cycle()

    assert result.blocked == 1
    with session_factory() as session:
        blocks = session.query(BlockedIP).all()
        assert len(blocks) == 1
        assert blocks[0].block_count == 2


def test_whitelisted_ip_is_skipped(tmp_path):
    settings = build_settings(tmp_path)
    settings.whitelist_ips = ["203.0.113.0/24", "192.168.0.0/16"]
    session_factory = build_session_factory(settings)
    init_db(session_factory)
    event = {
        "event_type": "alert",
        "timestamp": "2026-05-26T12:34:56.000000+00:00",
        "src_ip": "203.0.113.5",
        "dest_ip": "192.168.1.10",
        "dest_port": 443,
        "proto": "TCP",
        "in_iface": "tzsp0",
        "alert": {"severity": 1, "signature_id": 2100498, "gid": 1, "category": "cat", "signature": "sig"},
    }
    service = RuntimeService(
        settings=settings,
        session_factory=session_factory,
        mikrotik=FakeMikroTik(),
        telegram=FakeTelegram(),
        suricata_reader=FakeSuricata([event]),
    )

    result = service.run_worker_cycle()

    assert result.skipped == 1
    with session_factory() as session:
        assert session.query(BlockedIP).count() == 0
        assert session.query(AlertEvent).one().reason == "target_whitelisted"


def test_resync_runs_after_router_reboot(tmp_path):
    event = {
        "event_type": "alert",
        "timestamp": "2026-05-26T12:34:56.000000+00:00",
        "src_ip": "203.0.113.5",
        "dest_ip": "192.168.1.10",
        "dest_port": 443,
        "proto": "TCP",
        "in_iface": "tzsp0",
        "alert": {"severity": 1, "signature_id": 2100498, "gid": 1, "category": "cat", "signature": "sig"},
    }
    fake_mikrotik = FakeMikroTik()
    fake_telegram = FakeTelegram()
    service, session_factory = build_service(tmp_path, [event])
    service.mikrotik = fake_mikrotik
    service.telegram = fake_telegram
    service.run_worker_cycle()
    fake_mikrotik.uptime_values = [100, 50]
    service.suricata_reader.events = []

    service.run_worker_cycle()
    service.run_worker_cycle()

    assert "203.0.113.5" in fake_mikrotik.blocks
    assert fake_telegram.system
    with session_factory() as session:
        state = session.get(AppState, "worker.last_router_uptime_seconds")
        assert state is not None
