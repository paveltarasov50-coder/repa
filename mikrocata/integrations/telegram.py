from __future__ import annotations

import logging
from datetime import datetime

import requests

from ..config import Settings
from ..domain.filters import escape_html_safe, parse_event_timestamp, sanitize_text

LOGGER = logging.getLogger(__name__)


class TelegramNotifier:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def send_alert(
        self,
        event: dict | None = None,
        wanted_ip: str | None = None,
        src_ip: str | None = None,
        wanted_port: int | None = None,
        action_type: str = "BLOCKED",
    ) -> bool:
        if not self._enabled():
            return False
        payload = {
            "chat_id": self.settings.telegram_chat_id,
            "text": self.format_alert_message(event, wanted_ip, src_ip, wanted_port, action_type),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if wanted_ip and isinstance(event, dict):
            payload["reply_markup"] = {
                "inline_keyboard": [[
                    {"text": "AbuseIPDB", "url": f"https://www.abuseipdb.com/check/{wanted_ip}"},
                    {"text": "VirusTotal", "url": f"https://www.virustotal.com/gui/ip-address/{wanted_ip}"},
                ]]
            }
        return self._post("sendMessage", payload)

    def send_system_notification(self, message: str, notification_type: str = "SYSTEM") -> bool:
        if not self._enabled():
            return False
        emoji_map = {
            "SYSTEM": "🖥️",
            "RESTORE": "🔄",
            "ERROR": "❌",
            "WARNING": "⚠️",
            "INFO": "ℹ️",
            "START": "🚀",
            "STOP": "🛑",
        }
        emoji = emoji_map.get(notification_type, "🔔")
        payload = {
            "chat_id": self.settings.telegram_chat_id,
            "text": (
                f"{emoji} <b>Mikrocata System Notification</b> {emoji}\n\n"
                f"<b>Тип:</b> <code>{escape_html_safe(notification_type)}</code>\n"
                f"<b>Время:</b> <code>{datetime.now().strftime('%d.%m.%Y %H:%M:%S')}</code>\n"
                f"<b>Сообщение:</b> <i>{escape_html_safe(message)}</i>\n\n"
                "#mikrocata #system"
            ),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        return self._post("sendMessage", payload)

    def format_alert_message(
        self,
        event: dict | None,
        wanted_ip: str | None,
        src_ip: str | None,
        wanted_port: int | None,
        action_type: str,
    ) -> str:
        try:
            if not isinstance(event, dict):
                return (
                    "⚠️ <b>Alert Data Issue</b>\n"
                    f"IP: {escape_html_safe(wanted_ip)}\n"
                    f"Action: {escape_html_safe(action_type)}\n"
                    "Error: Invalid event format"
                )
            alert = event.get("alert", {})
            if not isinstance(alert, dict) or not alert:
                return (
                    "⚠️ <b>Missing Alert Data</b>\n"
                    f"IP: {escape_html_safe(wanted_ip)}\n"
                    f"Action: {escape_html_safe(action_type)}"
                )

            timestamp = event.get("timestamp")
            protocol = event.get("proto", "N/A")
            in_iface = event.get("in_iface", "N/A")
            severity = alert.get("severity")
            severity_emoji = self._severity_emoji(severity)
            protocol_emoji = self._protocol_emoji(protocol)
            formatted_time = parse_event_timestamp(timestamp).strftime("%d.%m.%Y %H:%M:%S") if timestamp else "N/A"
            signature = sanitize_text(alert.get("signature"))
            if len(signature) > 150:
                signature = signature[:147] + "..."
            action_emoji = "🚫" if action_type == "BLOCKED" else "🔄"

            return f"""{action_emoji} <b>Mikrocata Alert - {escape_html_safe(action_type)}</b> {action_emoji}

<b>🎯 Заблокирован IP:</b> <code>{escape_html_safe(wanted_ip or 'N/A')}</code>

<b>📡 Основная информация:</b>
• 🔒 Действие: <code>{escape_html_safe(action_type)}</code>
• {severity_emoji} Серьезность: <code>Уровень {escape_html_safe(severity or 'N/A')}</code>
• ⏰ Время: <code>{escape_html_safe(formatted_time)}</code>

<b>🌐 Сетевые данные:</b>
• 📡 Источник: <code>{escape_html_safe(src_ip or 'N/A')}</code>
• {protocol_emoji} Протокол: <code>{escape_html_safe(protocol)}</code>
• 🔌 Порт: <code>{escape_html_safe(wanted_port or 'N/A')}</code>

<b>📝 Детали алерта:</b>
• 🆔 SID: <code>{escape_html_safe(alert.get('signature_id', 'N/A'))}</code>
• 📋 GID: <code>{escape_html_safe(alert.get('gid', 'N/A'))}</code>
• 📄 Категория: <code>{escape_html_safe(alert.get('category', 'N/A'))}</code>
• 📖 Описание: <i>{escape_html_safe(signature or 'N/A')}</i>

<b>📊 Метаданные:</b>
• 🏷️ Интерфейс: <code>{escape_html_safe(in_iface)}</code>

💡 <i>Используйте кнопки ниже для анализа IP</i>

#mikrocata #security #alert""".strip()
        except Exception as exc:  # pragma: no cover - defensive formatting
            LOGGER.warning("Error formatting Telegram alert: %s", exc)
            return (
                "⚠️ <b>Error formatting alert message</b>\n"
                f"IP: {escape_html_safe(wanted_ip)}\n"
                f"Error: {escape_html_safe(exc)}"
            )

    def _enabled(self) -> bool:
        return bool(self.settings.telegram_enabled and self.settings.telegram_token and self.settings.telegram_chat_id)

    @staticmethod
    def _severity_emoji(severity: int | str | None) -> str:
        try:
            level = int(severity) if severity is not None and str(severity).isdigit() else 0
        except (TypeError, ValueError):
            level = 0
        return {1: "🟢", 2: "🟡", 3: "🔴"}.get(level, "⚪")

    @staticmethod
    def _protocol_emoji(protocol: str | None) -> str:
        value = str(protocol or "").upper()
        return {"TCP": "🔷", "UDP": "🔶", "ICMP": "💠"}.get(value, "🔸")

    def _post(self, method: str, payload: dict) -> bool:
        try:
            response = requests.post(
                f"https://api.telegram.org/bot{self.settings.telegram_token}/{method}",
                json=payload,
                timeout=10,
            )
            response.raise_for_status()
            return True
        except requests.RequestException as exc:  # pragma: no cover - network integration
            LOGGER.warning("Telegram request failed: %s", exc)
            return False
