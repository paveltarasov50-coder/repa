from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import build_session_factory, init_db
from ..domain.services import RuntimeService
from ..logging import configure_logging
from ..schemas import AlertEventResponse, BlockedIPCreate, BlockedIPResponse, HealthResponse, MessageResponse, StatusResponse


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings)
    session_factory = build_session_factory(settings)
    init_db(session_factory)
    runtime = RuntimeService(settings=settings, session_factory=session_factory)

    app = FastAPI(title=settings.app_name)
    app.state.session_factory = session_factory
    app.state.runtime = runtime

    def get_session() -> Session:
        session = app.state.session_factory()
        try:
            yield session
        finally:
            session.close()

    def get_runtime() -> RuntimeService:
        return app.state.runtime

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(status="ok", service=settings.app_name)

    @app.get("/status", response_model=StatusResponse)
    def status(session: Session = Depends(get_session), service: RuntimeService = Depends(get_runtime)) -> StatusResponse:
        return StatusResponse(**service.get_status(session))

    @app.get("/blocked-ips", response_model=list[BlockedIPResponse])
    def list_blocked_ips(session: Session = Depends(get_session), service: RuntimeService = Depends(get_runtime)) -> list[BlockedIPResponse]:
        return [BlockedIPResponse.model_validate(item) for item in service.list_blocked_ips(session)]

    @app.post("/blocked-ips", response_model=BlockedIPResponse)
    def create_block(
        payload: BlockedIPCreate,
        session: Session = Depends(get_session),
        service: RuntimeService = Depends(get_runtime),
    ) -> BlockedIPResponse:
        item = service.create_manual_block(session, payload)
        session.commit()
        return BlockedIPResponse.model_validate(item)

    @app.delete("/blocked-ips/{ip_address}", response_model=MessageResponse)
    def delete_block(
        ip_address: str,
        session: Session = Depends(get_session),
        service: RuntimeService = Depends(get_runtime),
    ) -> MessageResponse:
        if not service.delete_block(session, ip_address):
            raise HTTPException(status_code=404, detail="IP block not found")
        session.commit()
        return MessageResponse(message=f"Removed block for {ip_address}")

    @app.get("/alerts", response_model=list[AlertEventResponse])
    def list_alerts(
        limit: int = 100,
        session: Session = Depends(get_session),
        service: RuntimeService = Depends(get_runtime),
    ) -> list[AlertEventResponse]:
        return [AlertEventResponse.model_validate(item) for item in service.list_alerts(session, limit=limit)]

    @app.post("/reload-config", response_model=MessageResponse)
    def reload_config(service: RuntimeService = Depends(get_runtime)) -> MessageResponse:
        service.reload_config()
        return MessageResponse(message="Configuration reloaded")

    @app.post("/worker/resync", response_model=MessageResponse)
    def worker_resync(service: RuntimeService = Depends(get_runtime)) -> MessageResponse:
        count = service.resync_blocks()
        return MessageResponse(message=f"Resynced {count} active block(s)")

    return app
