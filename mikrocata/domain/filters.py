from __future__ import annotations

import html
import ipaddress
import re
from datetime import UTC, datetime


def escape_html_safe(text: str | None) -> str:
    return html.escape("" if text is None else str(text))


def sanitize_text(text: str | None) -> str:
    if not text:
        return ""
    return "".join(char for char in str(text) if ord(char) < 128)


def parse_event_timestamp(value: str | None) -> datetime:
    if not value:
        return datetime.now(UTC)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(UTC)


def ip_in_whitelist(ip_to_check: str, whitelist: list[str]) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_to_check)
    except ValueError:
        return False

    for entry in whitelist:
        if not entry:
            continue
        if "/" in entry:
            try:
                if ip_obj in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        elif ip_to_check == entry:
            return True
        elif entry.endswith(":") and ip_to_check.startswith(entry):
            return True
    return False


def matches_ignore_rule(signature_id: int | None, signature: str | None, rules: list[dict[str, str]]) -> bool:
    for rule in rules:
        pattern = rule["pattern"]
        rule_type = rule["rule_type"]
        if rule_type == "sid" and signature_id is not None and pattern.isdigit() and int(pattern) == signature_id:
            return True
        if rule_type == "regex" and signature and re.search(pattern, signature):
            return True
        if rule_type == "exact" and signature and signature == pattern:
            return True
    return False


def should_process_event(event: dict, severity_levels: list[int], listen_interfaces: list[str], ignore_rules: list[dict[str, str]]) -> tuple[bool, str | None]:
    alert = event.get("alert")
    if not isinstance(alert, dict):
        return False, "missing_alert"
    severity = alert.get("severity")
    signature_id = alert.get("signature_id")
    signature = alert.get("signature")
    if severity not in severity_levels:
        return False, "severity_filtered"
    if listen_interfaces:
        iface = str(event.get("in_iface", ""))
        if iface and iface not in listen_interfaces:
            return False, "interface_filtered"
    if matches_ignore_rule(signature_id, signature, ignore_rules):
        return False, "ignored"
    return True, None


def determine_target(event: dict, whitelist: list[str]) -> tuple[str, int | None, str | None]:
    src_ip = event.get("src_ip")
    dest_ip = event.get("dest_ip")
    proto = event.get("proto")
    if src_ip and ip_in_whitelist(src_ip, whitelist):
        return str(dest_ip), event.get("src_port"), proto
    return str(src_ip), event.get("dest_port"), proto


def dedupe_alerts(events: list[dict]) -> list[dict]:
    unique_by_ip: dict[str, dict] = {}
    for event in events:
        src_ip = event.get("src_ip")
        if src_ip:
            unique_by_ip[src_ip] = event
    return list(unique_by_ip.values())
