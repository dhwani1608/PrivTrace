"""Milestone 4: feedback per finding, precision per rule, suggestions, expiring share links."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from privtrace.api.feedback import shareable
from privtrace.api.main import create_app
from privtrace.db.models import ScanRecord, ShareRecord
from privtrace.db.session import make_engine
from privtrace.scan import run_scan

LEAK = "import logging\nlog = logging.getLogger(__name__)\ndef f(email):\n    log.info('x %s', email)\n"


def _setup(tmp_path, monkeypatch=None):
    sm = sessionmaker(bind=make_engine("sqlite:///:memory:"), expire_on_commit=False)
    (tmp_path / "a.py").write_text(LEAK)
    res, _ = run_scan(tmp_path, ["dpdp"])
    res.scan_id = "s1"
    with sm() as s:
        s.add(ScanRecord(id="s1", source_type="github", source_ref="https://github.com/x/y", packs="dpdp-2023",
                         status="done", result_json=res.model_dump_json()))
        s.commit()
    return sm, TestClient(create_app(sessionmaker_=sm))


def test_feedback_is_redacted_and_feeds_precision(tmp_path):
    sm, c = _setup(tmp_path)
    for verdict in ("useful", "useful", "false_positive", "unclear"):
        r = c.post("/api/scans/s1/feedback", json={"rule_id": "DPDP-SEC-02", "pack_id": "dpdp-2023", "verdict": verdict,
                                                   "comment": "my test email fake.person@example.com shows up"})
        assert r.status_code == 201
    assert c.post("/api/scans/s1/feedback", json={"rule_id": "X-Y-1", "pack_id": "p", "verdict": "love it"}).status_code == 422
    assert c.post("/api/scans/nope/feedback", json={"rule_id": "X-Y-1", "pack_id": "p", "verdict": "useful"}).status_code == 404
    summary = c.get("/api/admin/feedback").json()  # APP_ENV=local: admin open in tests
    row = next(r for r in summary["per_rule"] if r["rule_id"] == "DPDP-SEC-02")
    assert row["useful"] == 2 and row["false_positive"] == 1 and row["precision"] == round(2 / 3, 3)
    assert all("fake.person@example.com" not in x["comment"] for x in summary["recent"])
    assert summary["changes"] and summary["changes"][0]["commit"]


def test_suggestions_are_redacted(tmp_path):
    _, c = _setup(tmp_path)
    assert c.post("/api/suggestions", json={"text": "Add a SEBI pack; call me on +91 98765 43210"}).status_code == 201
    s = c.get("/api/admin/feedback").json()["suggestions"][0]["text"]
    assert "98765" not in s and "SEBI" in s


def test_share_link_strips_code_and_expires(tmp_path):
    sm, c = _setup(tmp_path)
    r = c.post("/api/scans/s1/share?days=7").json()
    shared = c.get(f"/api/shared/{r['token']}")
    assert shared.status_code == 200 and shared.headers["x-robots-tag"] == "noindex"
    body = shared.json()
    assert body["shared"] and body["fix_all_prompt"] is None and body["file_prompts"] == {}
    assert all(x["fix_prompt"] is None and x["fix_diff"] is None for x in body["results"])
    assert any(x["evidence"] for x in body["results"])  # redacted evidence stays
    with sm() as s:
        rec = s.get(ShareRecord, r["token"])
        rec.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        s.commit()
    assert c.get(f"/api/shared/{r['token']}").status_code == 404
    assert c.get("/api/shared/not-a-token").status_code == 404


def test_shareable_never_contains_prompts(tmp_path):
    (tmp_path / "a.py").write_text(LEAK)
    res, _ = run_scan(tmp_path, ["dpdp"])
    assert res.fix_all_prompt  # the full report has them
    data = shareable(res)
    assert "Fix prompt" not in str(data) and data["fix_all_prompt"] is None


def test_stage_messages_name_rule_counts():
    from privtrace.api.jobs import stage_messages

    msg = stage_messages(["dpdp-2023", "security-baseline"])["evaluating"]
    assert msg.startswith("Checking ") and "DPDP" in msg and "Security" in msg
