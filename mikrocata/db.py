from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import Settings


class Base(DeclarativeBase):
    pass


def build_engine(settings: Settings):
    connect_args = {"check_same_thread": False} if settings.app_database_url.startswith("sqlite") else {}
    return create_engine(settings.app_database_url, future=True, connect_args=connect_args)


def build_session_factory(settings: Settings) -> sessionmaker:
    engine = build_engine(settings)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(session_factory: sessionmaker) -> None:
    from . import models  # noqa: F401

    Base.metadata.create_all(bind=session_factory.kw["bind"])
