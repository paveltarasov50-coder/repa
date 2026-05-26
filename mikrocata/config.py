from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="Mikrocata API", alias="APP_NAME")
    app_env: str = Field(default="development", alias="APP_ENV")
    app_debug: bool = Field(default=False, alias="APP_DEBUG")
    app_host: str = Field(default="0.0.0.0", alias="APP_HOST")
    app_port: int = Field(default=8080, alias="APP_PORT")
    app_log_level: str = Field(default="INFO", alias="APP_LOG_LEVEL")
    app_database_url: str = Field(default="sqlite:///./data/mikrocata.db", alias="APP_DATABASE_URL")
    state_directory: Path = Field(default=Path("./data"), alias="APP_STATE_DIRECTORY")
    app_version: str = Field(default="4.0.0", alias="APP_VERSION")

    worker_poll_interval_seconds: float = Field(default=2.0, alias="WORKER_POLL_INTERVAL_SECONDS")
    worker_add_on_start: bool = Field(default=False, alias="WORKER_ADD_ON_START")
    worker_auto_resync_on_start: bool = Field(default=True, alias="WORKER_AUTO_RESYNC_ON_START")
    worker_uptime_check_interval_seconds: int = Field(default=300, alias="WORKER_UPTIME_CHECK_INTERVAL_SECONDS")
    worker_minimum_boot_seconds: int = Field(default=900, alias="WORKER_MINIMUM_BOOT_SECONDS")

    mikrotik_enabled: bool = Field(default=True, alias="MIKROTIK_ENABLED")
    mikrotik_username: str = Field(default="mikrocata2selks", alias="MIKROTIK_USERNAME")
    mikrotik_password: str = Field(default="", alias="MIKROTIK_PASSWORD")
    mikrotik_host: str = Field(default="192.168.10.1", alias="MIKROTIK_HOST")
    mikrotik_timeout: str = Field(default="1d", alias="MIKROTIK_TIMEOUT")
    mikrotik_use_ssl: bool = Field(default=False, alias="MIKROTIK_USE_SSL")
    mikrotik_port: int = Field(default=8728, alias="MIKROTIK_PORT")
    mikrotik_block_list_name: str = Field(default="Suricata", alias="MIKROTIK_BLOCK_LIST_NAME")
    mikrotik_allow_self_signed_certs: bool = Field(default=False, alias="MIKROTIK_ALLOW_SELF_SIGNED_CERTS")

    telegram_enabled: bool = Field(default=False, alias="TELEGRAM_ENABLED")
    telegram_token: str = Field(default="", alias="TELEGRAM_TOKEN")
    telegram_chat_id: str = Field(default="", alias="TELEGRAM_CHAT_ID")

    suricata_log_directory: Path = Field(
        default=Path("/opt/SELKS/docker/containers-data/suricata/logs"),
        alias="SURICATA_LOG_DIRECTORY",
    )
    suricata_eve_json_filename: str = Field(default="eve.json", alias="SURICATA_EVE_JSON_FILENAME")
    suricata_ignore_file: Path = Field(default=Path("./data/ignore.rules"), alias="SURICATA_IGNORE_FILE")
    suricata_listen_interfaces: list[str] = Field(default_factory=lambda: ["tzsp0"], alias="SURICATA_LISTEN_INTERFACES")
    suricata_severity_levels: list[int] = Field(default_factory=lambda: [1, 2], alias="SURICATA_SEVERITY_LEVELS")

    whitelist_ips: list[str] = Field(
        default_factory=lambda: [
            "127.0.0.1",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "1.1.1.1",
            "8.8.8.8",
            "fe80::/10",
        ],
        alias="SECURITY_WHITELIST_IPS",
    )
    enable_ipv6: bool = Field(default=False, alias="SECURITY_ENABLE_IPV6")
    comment_time_format: str = Field(default="%Y-%m-%d %H:%M:%S", alias="SECURITY_COMMENT_TIME_FORMAT")

    @computed_field
    @property
    def suricata_eve_json_path(self) -> Path:
        return self.suricata_log_directory / self.suricata_eve_json_filename


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    settings.state_directory.mkdir(parents=True, exist_ok=True)
    settings.suricata_ignore_file.parent.mkdir(parents=True, exist_ok=True)
    return settings
