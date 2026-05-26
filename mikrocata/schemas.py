from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str
    service: str


class StatusResponse(BaseModel):
    status: str
    worker_last_offset: int
    worker_last_run_at: datetime | None
    worker_last_error: str | None
    blocked_ip_count: int
    alert_event_count: int


class BlockedIPCreate(BaseModel):
    ip_address: str
    comment: str = Field(default="Manual block via API")
    source_ip: str | None = None
    target_port: int | None = None
    protocol: str | None = None
    signature_id: int | None = None
    signature: str | None = None
    category: str | None = None
    severity: int | None = None


class BlockedIPResponse(BaseModel):
    id: int
    ip_address: str
    source_ip: str | None
    target_port: int | None
    protocol: str | None
    comment: str
    signature_id: int | None
    signature: str | None
    category: str | None
    severity: int | None
    first_seen_at: datetime
    last_seen_at: datetime
    block_count: int
    active: bool
    last_action: str

    class Config:
        from_attributes = True


class AlertEventResponse(BaseModel):
    id: int
    src_ip: str | None
    dest_ip: str | None
    target_ip: str | None
    target_port: int | None
    protocol: str | None
    signature_id: int | None
    signature: str | None
    category: str | None
    severity: int | None
    event_timestamp: datetime | None
    action: str
    reason: str | None

    class Config:
        from_attributes = True


class MessageResponse(BaseModel):
    message: str
