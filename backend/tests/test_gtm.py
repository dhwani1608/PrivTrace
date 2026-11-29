"""Milestone 9: waitlist (consent + delete), cookieless page counts, free-scan rate limit, stats, changelog, traction."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from privtrace.api.gtm import RateLimiter, changelog
from privtrace.api.main import create_app
from privtrace.db.models import AutopilotRecord, PageHitRecord, ScanRecord, WaitlistRecord
from privtrace.db.session import make_engine


def _client(monkeypatch=None, free=None):
    if monkeypatch is not None and free is not None:
        monkeypatch.setenv("PRIVTRACE_FREE_SCANS_PER_HOUR", str(free))
    sm = sessionmaker(bind=make_engine("sqlite:///:memory:"), expire_on_commit=False)
    return sm, TestClient(create_app(sessionmaker_=sm, run_inline=False))


def test_waitlist_requires_consent_and_can_be_deleted():
    sm, c = _client()
    assert c.post("/api/waitlist", json={"email": "pilot@example.com", "consent": False}).status_code == 400
    assert c.post("/api/waitlist", json={"email": "not-an-email", "consent": True}).status_code == 400
    r = c.post("/api/waitlist", json={"email": "Pilot@Example.com", "sector": "Fintech / lending", "consent": True}).json()
    assert r["status"] == "joined"
    assert c.post("/api/waitlist", json={"email": "pilot@example.com", "consent": True}).json()["status"] == "already_on_list"
    with sm() as s:
        rec = s.query(WaitlistRecord).one()
        assert rec.email == "pilot@example.com" and "delete this sign-up" in rec.consent_text
    assert c.delete(r["delete_url"]).status_code == 204
    assert c.delete(r["delete_url"]).status_code == 404
    with sm() as s:
        assert s.query(WaitlistRecord).count() == 0


def test_page_hits_store_no_identifiers():
    sm, c = _client()
    for p in ("/", "/", "/stats", "/some/private/path?email=x@y.z"):
        assert c.post("/api/hit", json={"path": p}, headers={"X-Forwarded-For": "203.0.113.9", "User-Agent": "x"}).status_code == 204
    with sm() as s:
        rows = {(h.path, h.hits) for h in s.query(PageHitRecord).all()}
    assert rows == {("/", 2), ("/stats", 1), ("other", 1)}
    assert "203.0.113.9" not in str(rows)


def test_free_public_scans_are_rate_limited(monkeypatch):
    monkeypatch.setattr("privtrace.api.main.run_job", lambda *a, **k: None)  # no clone: tests stay offline
    _, c = _client(monkeypatch, free=2)
    form = {"packs": "dpdp", "github_url": "https://github.com/octo/hello", "use_ai": "false"}
    codes = [c.post("/api/scans", data=form, headers={"X-Forwarded-For": "198.51.100.7"}).status_code for _ in range(3)]
    assert codes[:2] == [202, 202] and codes[2] == 429
    assert c.post("/api/scans", data=form, headers={"X-Forwarded-For": "198.51.100.8"}).status_code == 202  # per client


def test_rate_limiter_window():
    rl = RateLimiter(2, 10)
    assert rl.allow("a", 0) and rl.allow("a", 1) and not rl.allow("a", 2) and rl.allow("a", 12)


def test_public_stats_and_traction_count_real_rows():
    sm, c = _client()
    with sm() as s:
        s.add(ScanRecord(id="s1", source_type="github", source_ref="https://github.com/a/b", packs="dpdp-2023", status="done", overall_score=30))
        s.add(ScanRecord(id="s2", source_type="github", source_ref="https://github.com/a/b", packs="dpdp-2023", status="done",
                         overall_score=60, baseline_id="s1"))
        s.add(AutopilotRecord(id="a1", scan_id="s1", status="done", pr_url="https://github.com/a/b/pull/1",
                              report_json=json.dumps({"targets": [{"status": "fixed"}, {"status": "gave_up"}]})))
        s.commit()
    st = c.get("/api/stats").json()
    assert st["repos_scanned"] == 1 and st["scans"] == 2 and st["autopilot_prs"] == 1 and st["autopilot_fixes"] == 1
    tr = c.get("/api/admin/traction").json()  # APP_ENV=local in tests
    assert tr["totals"]["scans"] == 2 and tr["totals"]["activation_rate"] == 1.0


def test_changelog_is_generated_from_git_and_served():
    entries = changelog()
    assert entries and {"date", "commit", "kind", "title"} <= set(entries[0])
    assert any(e["milestone"] for e in entries)
    _, c = _client()
    assert c.get("/api/changelog").json()[0]["commit"] == entries[0]["commit"]


def test_state_of_dpdp_endpoint_is_anonymous():
    _, c = _client()
    body = c.get("/api/state-of-dpdp").json()
    assert body["pack"] == "dpdp-2023" and body["published"] is False
    assert "github.com" not in json.dumps(body)
