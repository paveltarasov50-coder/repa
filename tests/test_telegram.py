from mikrocata.config import Settings
from mikrocata.integrations.telegram import TelegramNotifier


def build_settings():
    return Settings(
        TELEGRAM_ENABLED=True,
        TELEGRAM_TOKEN="token",
        TELEGRAM_CHAT_ID="chat",
    )


def test_format_alert_message_contains_expected_fields():
    notifier = TelegramNotifier(build_settings())
    message = notifier.format_alert_message(
        event={
            "timestamp": "2026-05-26T12:34:56.000000+00:00",
            "proto": "TCP",
            "in_iface": "tzsp0",
            "alert": {
                "severity": 1,
                "signature_id": 2100498,
                "gid": 1,
                "category": "Attempted Administrator Privilege Gain",
                "signature": "Test signature",
            },
        },
        wanted_ip="203.0.113.5",
        src_ip="198.51.100.20",
        wanted_port=443,
        action_type="BLOCKED",
    )
    assert "203.0.113.5" in message
    assert "2100498" in message
    assert "Test signature" in message
    assert "tzsp0" in message


def test_format_alert_message_handles_invalid_event():
    notifier = TelegramNotifier(build_settings())
    message = notifier.format_alert_message(
        event=None,
        wanted_ip="203.0.113.5",
        src_ip=None,
        wanted_port=None,
        action_type="BLOCKED",
    )
    assert "Alert Data Issue" in message
