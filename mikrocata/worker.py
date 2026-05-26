from __future__ import annotations

import logging
import time

from .config import get_settings
from .db import build_session_factory, init_db
from .domain.services import RuntimeService
from .logging import configure_logging

LOGGER = logging.getLogger(__name__)


def run_worker_forever() -> None:
    settings = get_settings()
    configure_logging(settings)
    session_factory = build_session_factory(settings)
    init_db(session_factory)
    runtime = RuntimeService(settings=settings, session_factory=session_factory)
    runtime.reload_config()
    if settings.worker_auto_resync_on_start:
        runtime.resync_blocks()
    while True:
        try:
            runtime.run_worker_cycle()
        except Exception as exc:  # pragma: no cover - long-running process
            LOGGER.exception("Worker cycle failed: %s", exc)
            with session_factory() as session:
                runtime._set_state(session, "worker.last_error", str(exc))
                session.commit()
        time.sleep(settings.worker_poll_interval_seconds)
