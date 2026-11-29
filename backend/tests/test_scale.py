"""Milestone 8: dispatch to Cloud Run Jobs / Pub/Sub, structured logging with trace ids, anonymised metrics."""

from __future__ import annotations

import base64
import json
import logging
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from privtrace.analytics import anonymise, export_bigquery, loc_bucket, state_of_readiness
from privtrace.core.logging import JsonFormatter, trace_from_header, trace_id
from privtrace.db.models import ScanMetricsRecord
from privtrace.dispatch import Dispatcher, dispatch_or_inline


class Resp:
    def __init__(self, body=None, content=b""):
        self.body, self.content = body or {}, content

    def raise_for_status(self):
        return None

    def json(self):
        return self.body


class FakeSession:
    project = "proj"

    def __init__(self):
        self.calls: list[tuple[str, str, object]] = []

    def post(self, url, json=None, params=None, data=None, headers=None, timeout=None):
        self.calls.append(("POST", url, json if json is not None else params))
        if url.endswith(":publish"):
            return Resp({"messageIds": ["m1"]})
        if "insertAll" in url:
            return Resp({})
        return Resp({"name": "projects/proj/locations/asia-south1/jobs/privtrace-scan/executions/e1"})

    def get(self, url, params=None, timeout=None):
        self.calls.append(("GET", url, params))
        return Resp(content=b"PK-zip")

    def delete(self, url, timeout=None):
        self.calls.append(("DELETE", url, None))
        return Resp()


def test_inline_mode_schedules_locally(monkeypatch):
    monkeypatch.delenv("PRIVTRACE_DISPATCH", raising=False)
    ran: list[str] = []
    assert dispatch_or_inline("scan", "s1", lambda: ran.append("x"), lambda f: f()) == "inline" and ran == ["x"]


def test_jobs_mode_starts_cloud_run_job_with_env(monkeypatch):
    monkeypatch.setenv("PRIVTRACE_DISPATCH", "jobs")
    sess = FakeSession()
    d = Dispatcher(session=sess)
    name = d.start("scan", "s1", use_ai=False)
    method, url, body = sess.calls[0]
    assert url.endswith("/projects/proj/locations/asia-south1/jobs/privtrace-scan:run") and name.endswith("/e1")
    env = {e["name"]: e["value"] for e in body["overrides"]["containerOverrides"][0]["env"]}
    assert env == {"PRIVTRACE_JOB_KIND": "scan", "SCAN_ID": "s1", "USE_AI": "False"}
    d.start("autopilot", "a1", autopilot_top=3)
    assert sess.calls[1][1].endswith("/jobs/privtrace-autopilot:run")


def test_pubsub_mode_publishes_and_push_starts_job(monkeypatch):
    monkeypatch.setenv("PRIVTRACE_DISPATCH", "pubsub")
    sess = FakeSession()
    d = Dispatcher(session=sess)
    assert d.start("scan", "s9") == "m1"
    msg = sess.calls[0][2]["messages"][0]
    payload = json.loads(base64.b64decode(msg["data"]))
    assert payload == {"kind": "scan", "id": "s9"}
    d.handle_push({"message": {"data": msg["data"]}})
    assert sess.calls[1][1].endswith("/jobs/privtrace-scan:run")
    with pytest.raises(ValueError):
        d.handle_push({"message": {"data": base64.b64encode(b'{"kind": "rm -rf", "id": "x"}').decode()}})


def test_zip_upload_staged_in_gcs_and_deleted_after_read(monkeypatch):
    monkeypatch.setenv("PRIVTRACE_UPLOAD_BUCKET", "pt-uploads")
    sess = FakeSession()
    d = Dispatcher(session=sess)
    d.stage_upload("s1", b"PK..")
    assert sess.calls[0][2] == {"uploadType": "media", "name": "uploads/s1.zip"}
    assert d.fetch_upload("s1") == b"PK-zip"
    assert sess.calls[-1][0] == "DELETE" and "uploads%2Fs1.zip" in sess.calls[-1][1]


def test_push_endpoint_hidden_unless_configured(monkeypatch):
    from privtrace.api.main import create_app

    monkeypatch.delenv("PRIVTRACE_PUSH_AUDIENCE", raising=False)
    c = TestClient(create_app())
    assert c.post("/internal/dispatch", json={}).status_code == 404
    monkeypatch.setenv("PRIVTRACE_PUSH_AUDIENCE", "https://privtrace.example/internal/dispatch")
    assert c.post("/internal/dispatch", json={}, headers={"Authorization": "Bearer forged"}).status_code == 401


def test_json_logs_carry_trace_and_are_redacted():
    from privtrace.core.redaction import RedactingFilter

    rec = logging.LogRecord("privtrace", logging.WARNING, __file__, 1, "user %s failed", ("fake.person@example.com",), None)
    RedactingFilter().filter(rec)
    tok = trace_id.set(trace_from_header("105445aa7843bc8bf206b12000100000/1;o=1"))
    try:
        line = json.loads(JsonFormatter("proj").format(rec))
    finally:
        trace_id.reset(tok)
    assert line["severity"] == "WARNING" and "fake.person@example.com" not in line["message"]
    assert line["logging.googleapis.com/trace"] == "projects/proj/traces/105445aa7843bc8bf206b12000100000"
    assert trace_from_header("not a trace") is None


def _metric(i: int, score: float, failed: dict[str, str], src="github", loc=500) -> ScanMetricsRecord:
    return ScanMetricsRecord(scan_id=f"scan{i}", created_at=datetime(2026, 11, 29, 10, 0, tzinfo=UTC), source_type=src,
                             packs="dpdp-2023,security-baseline", lines_of_code=loc, files_scanned=3, overall_score=score,
                             failed=1, needs_review=0, ai_calls=2, ai_cost_usd=0.001, rule_status_json=json.dumps(failed))


def test_anonymised_rows_have_no_identifiers():
    row = anonymise(_metric(1, 40.0, {"DPDP-SEC-02": "failed"}), salt="s")
    assert set(row) == {"scan_hash", "scan_date", "source_type", "packs", "loc_bucket", "overall_score", "failed",
                        "needs_review", "ai_calls", "ai_cost_usd", "rule_status"}
    assert "scan1" not in json.dumps(row) and row["scan_date"] == "2026-11-29" and row["loc_bucket"] == "<1k"
    assert loc_bucket(250_000) == "100k+"
    sess = FakeSession()
    assert export_bigquery([row], "proj.ds.scan_metrics", session=sess) == 1
    assert "/projects/proj/datasets/ds/tables/scan_metrics/insertAll" in sess.calls[0][1]


def test_state_of_readiness_needs_enough_scans():
    few = [_metric(i, 30.0, {"DPDP-SEC-02": "failed"}) for i in range(3)]
    s = state_of_readiness(few)
    assert s["scans"] == 3 and s["published"] is False and "top_failures" not in s
    many = [_metric(i, 30.0 + i, {"DPDP-SEC-02": "failed", "DPDP-ERA-01": "passed" if i % 2 else "failed"}) for i in range(10)]
    s = state_of_readiness(many)
    top = {t["rule_id"]: t["fail_rate"] for t in s["top_failures"]}
    assert s["published"] and top["DPDP-SEC-02"] == 1.0 and top["DPDP-ERA-01"] == 0.5 and s["median_score"] is not None
