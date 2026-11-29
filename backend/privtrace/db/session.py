"""Engine / session factory. DATABASE_URL -> Postgres; otherwise a local SQLite file.

Nothing here runs at import time: the engine is created on first use, so the API process starts
and answers `/healthz` even when the database is down. Creation is retried with backoff and a
failure is not cached, so the next request tries again.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from privtrace.core.config import get_settings
from privtrace.db.models import Base

log = logging.getLogger("privtrace.db")

_lock = threading.Lock()
_cached: sessionmaker[Session] | None = None


def make_engine(url: str | None, *, retries: int = 3, backoff_s: float = 0.5) -> Engine:
    if not url:
        path = Path.cwd() / ".privtrace" / "privtrace.db"
        path.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{path.as_posix()}"
    if url.startswith("sqlite") and ":memory:" in url:
        engine = create_engine(url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
    elif url.startswith("sqlite"):
        engine = create_engine(url, connect_args={"check_same_thread": False})
    else:
        engine = create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5, pool_timeout=10,
                               connect_args={"connect_timeout": 5} if url.startswith("postgresql") else {})
    for attempt in range(retries + 1):
        try:
            Base.metadata.create_all(engine)
            return engine
        except OperationalError as e:
            if attempt == retries:
                raise
            delay = backoff_s * (2**attempt)
            log.warning("database not reachable (%s); retry %d/%d in %.1fs", type(e.orig).__name__, attempt + 1, retries, delay)
            time.sleep(delay)
    raise AssertionError("unreachable")


def get_sessionmaker() -> sessionmaker[Session]:
    """Process-wide sessionmaker, created lazily on first use (thread-safe)."""
    global _cached
    if _cached is None:
        with _lock:
            if _cached is None:
                _cached = sessionmaker(bind=make_engine(get_settings().database_url), expire_on_commit=False)
    return _cached


def reset_sessionmaker() -> None:
    global _cached
    _cached = None


get_sessionmaker.cache_clear = reset_sessionmaker  # type: ignore[attr-defined]  # old lru_cache API


def db_ready(sm: sessionmaker[Session]) -> tuple[bool, str]:
    try:
        with sm() as s:
            s.execute(text("SELECT 1"))
        return True, "ok"
    except Exception as e:  # report, never raise: this backs /readyz
        return False, type(e).__name__
