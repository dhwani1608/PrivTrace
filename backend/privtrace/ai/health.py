"""Process-wide AI health, shown by /readyz. No network calls: it reports what scans observed."""

from __future__ import annotations

import threading
from datetime import UTC, datetime

from privtrace.core.config import Settings

_lock = threading.Lock()
_last_error: dict[str, object] | None = None
_last_ok: str | None = None


def record_error(code: int | None, error_type: str, message: str) -> None:
    global _last_error
    with _lock:
        _last_error = {"code": code, "type": error_type, "message": message, "at": datetime.now(UTC).isoformat()}


def record_ok() -> None:
    global _last_ok
    with _lock:
        _last_ok = datetime.now(UTC).isoformat()


def ai_status(settings: Settings) -> dict[str, object]:
    with _lock:
        err, ok = _last_error, _last_ok
    healthy = err is None or (ok is not None and ok > str(err["at"]))
    return {
        "ok": True,  # AI is optional: scans complete without it
        "configured": settings.gemini_configured,
        "model": settings.gemini_model if settings.gemini_configured else None,
        "last_call_ok": ok,
        "last_error": None if healthy else err,
    }
