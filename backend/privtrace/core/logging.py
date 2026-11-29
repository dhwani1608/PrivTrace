"""Structured JSON logging for Cloud Logging, with request trace ids.

On Cloud Run (K_SERVICE set) or with PRIVTRACE_LOG_JSON=1, every log line is one JSON object with
`severity`, `message`, `logger` and `logging.googleapis.com/trace`, taken from the
X-Cloud-Trace-Context header of the current request, so logs group under their request in Cloud
Logging. The redaction filter still runs first: no raw PII reaches any handler.
"""

from __future__ import annotations

import contextvars
import json
import logging
import os
import sys

trace_id: contextvars.ContextVar[str | None] = contextvars.ContextVar("trace_id", default=None)


class JsonFormatter(logging.Formatter):
    def __init__(self, project: str | None = None):
        super().__init__()
        self.project = project

    def format(self, record: logging.LogRecord) -> str:
        entry = {"severity": record.levelname, "message": record.getMessage(), "logger": record.name,
                 "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z")}
        t = trace_id.get()
        if t and self.project:
            entry["logging.googleapis.com/trace"] = f"projects/{self.project}/traces/{t}"
        elif t:
            entry["trace_id"] = t
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)


def json_logging_enabled() -> bool:
    return bool(os.environ.get("K_SERVICE") or os.environ.get("CLOUD_RUN_JOB") or os.environ.get("PRIVTRACE_LOG_JSON") == "1")


def setup_logging() -> None:
    from privtrace.core.redaction import install_log_redaction

    install_log_redaction()
    if not json_logging_enabled():
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(os.environ.get("GOOGLE_CLOUD_PROJECT")))
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers = [handler]
        lg.propagate = False


def trace_from_header(value: str | None) -> str | None:
    """'TRACE_ID/SPAN_ID;o=1' -> TRACE_ID."""
    if not value:
        return None
    t = value.split("/", 1)[0].strip()
    return t if t and all(c in "0123456789abcdefABCDEF" for c in t) else None
