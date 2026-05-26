from __future__ import annotations

import json
import logging
from pathlib import Path

from ..config import Settings

LOGGER = logging.getLogger(__name__)


class SuricataReader:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def get_initial_offset(self) -> int:
        try:
            return self.settings.suricata_eve_json_path.stat().st_size
        except FileNotFoundError:
            return 0

    def read_from_offset(self, offset: int) -> tuple[list[dict], int]:
        events: list[dict] = []
        path = self.settings.suricata_eve_json_path
        if not path.exists():
            return events, 0
        file_size = path.stat().st_size
        if offset > file_size:
            offset = 0
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            handle.seek(offset)
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    LOGGER.warning("Skipping invalid Suricata JSON line")
                    continue
                if payload.get("event_type") == "alert":
                    events.append(payload)
            new_offset = handle.tell()
        return events, new_offset

    def load_ignore_rules(self) -> list[dict[str, str]]:
        path = self.settings.suricata_ignore_file
        if not path.exists():
            return []
        rules: list[dict[str, str]] = []
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.partition("#")[0].strip()
            if not line:
                continue
            if line.startswith("re:"):
                rules.append({"pattern": line[3:].strip(), "rule_type": "regex"})
            elif line.isdigit():
                rules.append({"pattern": line, "rule_type": "sid"})
            else:
                rules.append({"pattern": line, "rule_type": "exact"})
        return rules
