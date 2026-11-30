"""Where scans and Autopilot runs execute.

PRIVTRACE_DISPATCH:
- `inline` (default; local dev, docker compose, tests): FastAPI background task in the API process.
- `jobs`:   the API starts a Cloud Run Job execution (Run Admin API v2) per scan / Autopilot run.
- `pubsub`: the API publishes {kind, id} to a Pub/Sub topic; a push subscription calls
            POST /internal/dispatch, which starts the Cloud Run Job. Decouples the API from the Jobs
            API and gives retries + a dead-letter topic for free.

ZIP uploads cannot be passed through env vars, so in `jobs`/`pubsub` mode they are staged at
gs://$PRIVTRACE_UPLOAD_BUCKET/uploads/<scan_id>.zip (bucket with a 1-day delete lifecycle rule).
The job downloads the object and deletes it immediately; customer code never touches the API's disk.

All Google APIs are called over REST with Application Default Credentials (google-auth), which keeps
the image free of per-service client libraries.
"""

from __future__ import annotations

import base64
import json
import logging
import os
from collections.abc import Callable
from typing import Any

log = logging.getLogger("privtrace.dispatch")

RUN_API = "https://run.googleapis.com/v2"
PUBSUB_API = "https://pubsub.googleapis.com/v1"
GCS_UPLOAD = "https://storage.googleapis.com/upload/storage/v1"
GCS_API = "https://storage.googleapis.com/storage/v1"


def mode() -> str:
    m = os.environ.get("PRIVTRACE_DISPATCH", "inline")
    return m if m in ("inline", "jobs", "pubsub") else "inline"


def _session() -> Any:
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    creds, project = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    sess = AuthorizedSession(creds)
    sess.project = os.environ.get("GOOGLE_CLOUD_PROJECT") or project  # type: ignore[attr-defined]
    return sess


class Dispatcher:
    """Starts work outside the request path. `session` is injectable for tests."""

    def __init__(self, session: Any = None):
        self._session = session
        self.region = os.environ.get("PRIVTRACE_REGION", "asia-south1")
        self.scan_job = os.environ.get("PRIVTRACE_SCAN_JOB", "privtrace-scan")
        self.autopilot_job = os.environ.get("PRIVTRACE_AUTOPILOT_JOB", "privtrace-autopilot")
        self.topic = os.environ.get("PRIVTRACE_DISPATCH_TOPIC", "privtrace-dispatch")
        self.bucket = os.environ.get("PRIVTRACE_UPLOAD_BUCKET")

    @property
    def s(self) -> Any:
        if self._session is None:
            self._session = _session()
        return self._session

    @property
    def project(self) -> str:
        return getattr(self.s, "project", None) or os.environ["GOOGLE_CLOUD_PROJECT"]

    # ---------------------------------------------------------------- uploads
    def stage_upload(self, scan_id: str, data: bytes) -> str:
        if not self.bucket:
            raise RuntimeError("PRIVTRACE_UPLOAD_BUCKET is required for ZIP uploads in jobs/pubsub mode")
        name = f"uploads/{scan_id}.zip"
        r = self.s.post(f"{GCS_UPLOAD}/b/{self.bucket}/o", params={"uploadType": "media", "name": name},
                        data=data, headers={"Content-Type": "application/zip"}, timeout=120)
        r.raise_for_status()
        return name

    def fetch_upload(self, scan_id: str) -> bytes:
        name = f"uploads%2F{scan_id}.zip"
        r = self.s.get(f"{GCS_API}/b/{self.bucket}/o/{name}", params={"alt": "media"}, timeout=120)
        r.raise_for_status()
        self.s.delete(f"{GCS_API}/b/{self.bucket}/o/{name}", timeout=60)  # delete as soon as it is read
        return r.content

    # ---------------------------------------------------------------- execution
    def run_job(self, job: str, env: dict[str, str]) -> str:
        url = f"{RUN_API}/projects/{self.project}/locations/{self.region}/jobs/{job}:run"
        body = {"overrides": {"containerOverrides": [{"env": [{"name": k, "value": v} for k, v in env.items()]}]}}
        r = self.s.post(url, json=body, timeout=30)
        r.raise_for_status()
        return str(r.json().get("name", ""))

    def publish(self, payload: dict[str, Any]) -> str:
        url = f"{PUBSUB_API}/projects/{self.project}/topics/{self.topic}:publish"
        data = base64.b64encode(json.dumps(payload).encode()).decode()
        r = self.s.post(url, json={"messages": [{"data": data, "attributes": {"kind": payload["kind"]}}]}, timeout=30)
        r.raise_for_status()
        return str(r.json()["messageIds"][0])

    def start(self, kind: str, ident: str, **extra: Any) -> str:
        """kind: scan | autopilot. Returns an execution or message id."""
        env = {"PRIVTRACE_JOB_KIND": kind, ("SCAN_ID" if kind == "scan" else "AUTOPILOT_RUN_ID"): ident,
               **{k.upper(): str(v) for k, v in extra.items() if v is not None}}
        if mode() == "pubsub":
            return self.publish({"kind": kind, "id": ident, **{k: v for k, v in extra.items() if v is not None}})
        return self.run_job(self.scan_job if kind == "scan" else self.autopilot_job, env)

    def handle_push(self, envelope: dict[str, Any]) -> str:
        """Pub/Sub push body -> start the job. Raises ValueError on a malformed message."""
        try:
            msg = json.loads(base64.b64decode(envelope["message"]["data"]))
            kind, ident = msg["kind"], msg["id"]
        except (KeyError, ValueError, TypeError) as e:
            raise ValueError("malformed Pub/Sub message") from e
        if kind not in ("scan", "autopilot"):
            raise ValueError("unknown job kind")
        extra = {k: v for k, v in msg.items() if k not in ("kind", "id")}
        env = {"PRIVTRACE_JOB_KIND": kind, ("SCAN_ID" if kind == "scan" else "AUTOPILOT_RUN_ID"): ident,
               **{k.upper(): str(v) for k, v in extra.items()}}
        return self.run_job(self.scan_job if kind == "scan" else self.autopilot_job, env)


def dispatch_or_inline(kind: str, ident: str, inline: Callable[[], None], schedule: Callable[[Callable[[], None]], None],
                       *, zip_bytes: bytes | None = None, **extra: Any) -> str:
    """Run inline (scheduled as a background task) or hand off to Cloud Run Jobs."""
    if mode() == "inline":
        schedule(inline)
        return "inline"
    d = Dispatcher()
    if zip_bytes is not None:
        d.stage_upload(ident, zip_bytes)
    return d.start(kind, ident, **extra)
