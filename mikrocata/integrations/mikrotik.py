from __future__ import annotations

import logging
import re
import socket
import ssl

from ..config import Settings

LOGGER = logging.getLogger(__name__)

try:
    from librouteros import connect
    from librouteros import exceptions as librouteros_exceptions
    from librouteros.query import Key
except ImportError:  # pragma: no cover - optional during tests
    connect = None
    librouteros_exceptions = None
    Key = None


class MikroTikClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.api = None
        self.ipv4_path = None
        self.ipv6_path = None
        self.resource_path = None

    def ensure_block(
        self,
        ip_address: str,
        comment: str,
        source_ip: str | None = None,
        target_port: int | None = None,
        protocol: str | None = None,
    ) -> bool:
        if not self.settings.mikrotik_enabled:
            LOGGER.info("MikroTik disabled; skipping block for %s", ip_address)
            return True
        api_path = self._address_list_path(ip_address)
        try:
            api_path.add(
                list=self.settings.mikrotik_block_list_name,
                address=ip_address,
                comment=comment,
                timeout=self.settings.mikrotik_timeout,
            )
            return True
        except Exception as exc:  # pragma: no cover - real router integration
            if librouteros_exceptions and isinstance(exc, librouteros_exceptions.TrapError):
                if "already have such entry" in str(exc):
                    return self._replace_entry(api_path, ip_address, comment)
            LOGGER.warning("Failed to ensure MikroTik block for %s: %s", ip_address, exc)
            return False

    def remove_block(self, ip_address: str) -> bool:
        if not self.settings.mikrotik_enabled:
            return True
        api_path = self._address_list_path(ip_address)
        if not Key:
            return True
        _id = Key(".id")
        _address = Key("address")
        _list = Key("list")
        try:
            rows = list(
                api_path.select(_id, _address, _list).where(
                    _address == ip_address,
                    _list == self.settings.mikrotik_block_list_name,
                )
            )
            for row in rows:
                api_path.remove(row[".id"])
            return True
        except Exception as exc:  # pragma: no cover - real router integration
            LOGGER.warning("Failed to remove MikroTik block for %s: %s", ip_address, exc)
            return False

    def list_blocks(self, ipv6: bool = False) -> list[dict]:
        if not self.settings.mikrotik_enabled:
            return []
        api_path = self._ipv6_path() if ipv6 else self._ipv4_path()
        if not Key:
            return []
        _address = Key("address")
        _list = Key("list")
        _timeout = Key("timeout")
        _comment = Key("comment")
        return list(
            api_path.select(_list, _address, _timeout, _comment).where(
                _list == self.settings.mikrotik_block_list_name
            )
        )

    def fetch_uptime_seconds(self) -> int | None:
        if not self.settings.mikrotik_enabled:
            return None
        self._connect()
        try:
            uptime = None
            for row in self.resource_path:
                uptime = row.get("uptime")
            if not uptime:
                return None
            return self._parse_uptime_to_seconds(str(uptime))
        except Exception as exc:  # pragma: no cover - real router integration
            LOGGER.warning("Failed to fetch MikroTik uptime: %s", exc)
            return None

    def _replace_entry(self, api_path, ip_address: str, comment: str) -> bool:
        if not Key:
            return False
        _id = Key(".id")
        _address = Key("address")
        _list = Key("list")
        rows = list(
            api_path.select(_id, _address, _list).where(
                _address == ip_address,
                _list == self.settings.mikrotik_block_list_name,
            )
        )
        for row in rows:
            api_path.remove(row[".id"])
        api_path.add(
            list=self.settings.mikrotik_block_list_name,
            address=ip_address,
            comment=comment,
            timeout=self.settings.mikrotik_timeout,
        )
        return True

    def _address_list_path(self, ip_address: str):
        if ":" in ip_address and self.settings.enable_ipv6:
            return self._ipv6_path()
        return self._ipv4_path()

    def _ipv4_path(self):
        self._connect()
        return self.ipv4_path

    def _ipv6_path(self):
        self._connect()
        return self.ipv6_path

    def _connect(self) -> None:
        if self.ipv4_path is not None and self.resource_path is not None:
            return
        if not connect:
            raise RuntimeError("librouteros is not installed")
        kwargs = {
            "username": self.settings.mikrotik_username,
            "password": self.settings.mikrotik_password,
            "host": self.settings.mikrotik_host,
            "port": self.settings.mikrotik_port,
        }
        try:
            if self.settings.mikrotik_use_ssl:
                context = ssl.create_default_context()
                if self.settings.mikrotik_allow_self_signed_certs:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    context.set_ciphers("DEFAULT@SECLEVEL=0")
                kwargs["ssl_wrapper"] = context.wrap_socket
            self.api = connect(**kwargs)
            self.ipv4_path = self.api.path("/ip/firewall/address-list")
            self.ipv6_path = self.api.path("/ipv6/firewall/address-list")
            self.resource_path = self.api.path("system/resource")
        except (OSError, socket.error) as exc:  # pragma: no cover - real router integration
            raise RuntimeError(f"Could not connect to MikroTik: {exc}") from exc

    @staticmethod
    def _parse_uptime_to_seconds(uptime: str) -> int:
        total_seconds = 0
        mapping = {"w": 7 * 24 * 3600, "d": 24 * 3600, "h": 3600, "m": 60, "s": 1}
        for suffix, multiplier in mapping.items():
            match = re.search(rf"(\A|\D)(\d+){suffix}", uptime)
            if match:
                total_seconds += int(match.group(2)) * multiplier
        return total_seconds
