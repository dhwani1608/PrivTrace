"""Go-to-market surfaces: waitlist, privacy-friendly page counts, public stats, changelog, traction.

We are a privacy product and dogfood that: no third-party trackers, no cookies, no IPs stored. Page
counts are per (day, path). The waitlist stores an email with consent to one purpose, and every
sign-up gets a delete link.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from privtrace.core.config import get_settings
from privtrace.db.models import (
    AutopilotRecord,
    CertificateRecord,
    CiRunRecord,
    FeedbackRecord,
    PageHitRecord,
    ScanRecord,
    WaitlistRecord,
)

CONSENT = "I agree that PrivTrace may email me about early access to PrivTrace. I can delete this sign-up at any time."
TRACKED_PATHS = {"/", "/changelog", "/stats", "/state-of-dpdp", "/pricing", "/scan"}
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}$")


class WaitlistIn(BaseModel):
    email: str = Field(max_length=254)
    sector: str | None = Field(default=None, max_length=40)
    consent: bool


def join_waitlist(sm: sessionmaker[Session], body: WaitlistIn) -> dict[str, str]:
    if not body.consent:
        raise ValueError("consent is required to join the waitlist")
    email = body.email.strip().lower()
    if not _EMAIL.match(email):
        raise ValueError("enter a valid email address")
    token = secrets.token_urlsafe(24)
    with sm() as s:
        try:
            s.add(WaitlistRecord(email=email, sector=(body.sector or None), consent_text=CONSENT, delete_token=token))
            s.commit()
        except IntegrityError:
            s.rollback()
            return {"status": "already_on_list"}
    return {"status": "joined", "delete_url": f"/api/waitlist/{token}"}


def leave_waitlist(sm: sessionmaker[Session], token: str) -> bool:
    with sm() as s:
        rec = s.scalars(select(WaitlistRecord).where(WaitlistRecord.delete_token == token)).first()
        if rec is None:
            return False
        s.delete(rec)
        s.commit()
        return True


def record_hit(sm: sessionmaker[Session], path: str) -> None:
    path = path if path in TRACKED_PATHS else "other"
    day = date.today().isoformat()
    with sm() as s:
        rec = s.get(PageHitRecord, (day, path))
        if rec is None:
            s.add(PageHitRecord(day=day, path=path, hits=1))
        else:
            rec.hits += 1
        s.commit()


class RateLimiter:
    """Sliding-window limit per key (per instance; good enough for the free public scan)."""

    def __init__(self, limit: int, window_s: float):
        self.limit, self.window = limit, window_s
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


def client_key(forwarded_for: str | None, host: str | None) -> str:
    """Rate-limit key; derived per request, never stored."""
    return (forwarded_for or "").split(",")[0].strip() or host or "unknown"


def public_stats(sm: sessionmaker[Session]) -> dict[str, Any]:
    with sm() as s:
        repos = s.scalar(select(func.count(func.distinct(ScanRecord.source_ref))).where(ScanRecord.status == "done")) or 0
        scans = s.scalar(select(func.count()).select_from(ScanRecord).where(ScanRecord.status == "done")) or 0
        runs = s.scalars(select(AutopilotRecord.report_json).where(AutopilotRecord.status == "done")).all()
        prs = s.scalar(select(func.count()).select_from(AutopilotRecord).where(AutopilotRecord.pr_url.is_not(None))) or 0
        certs = s.scalar(select(func.count()).select_from(CertificateRecord)) or 0
        waitlist = s.scalar(select(func.count()).select_from(WaitlistRecord)) or 0
        ci_fixed = s.scalar(select(func.coalesce(func.sum(CiRunRecord.fixed_count), 0))) or 0
    autopilot_fixed = sum(sum(1 for t in json.loads(r or "{}").get("targets", []) if t.get("status") == "fixed") for r in runs)
    return {"repos_scanned": repos, "scans": scans, "findings_fixed": int(ci_fixed) + autopilot_fixed,
            "autopilot_fixes": autopilot_fixed, "autopilot_prs": prs, "certificates_issued": certs,
            "waitlist": waitlist, "as_of": datetime.now(UTC).isoformat(timespec="seconds"),
            "note": "Live counters from the production database. Findings fixed = CI-verified fixes + Autopilot fixes."}


def traction(sm: sessionmaker[Session], days: int = 30) -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(days=days)
    with sm() as s:
        scans = s.scalars(select(ScanRecord).where(ScanRecord.created_at >= since)).all()
        signups = s.scalars(select(WaitlistRecord.created_at).where(WaitlistRecord.created_at >= since)).all()
        runs = s.scalars(select(AutopilotRecord).where(AutopilotRecord.created_at >= since)).all()
        hits = s.scalars(select(PageHitRecord).where(PageHitRecord.day >= since.date().isoformat())).all()
        fb = s.scalars(select(FeedbackRecord.verdict)).all()
    per_day: dict[str, dict[str, int]] = defaultdict(lambda: {"scans": 0, "signups": 0, "views": 0})
    for r in scans:
        per_day[r.created_at.date().isoformat()]["scans"] += 1
    for t in signups:
        per_day[t.date().isoformat()]["signups"] += 1
    for h in hits:
        per_day[h.day]["views"] += h.hits
    # Activation: a scanned target that later got a fix (Autopilot fixed something, or a rescan improved the score).
    targets = {r.source_ref for r in scans}
    by_id = {r.id: r for r in scans}
    activated: set[str] = set()
    for run in runs:
        rep = json.loads(run.report_json or "{}")
        if any(t.get("status") == "fixed" for t in rep.get("targets", [])) and run.scan_id in by_id:
            activated.add(by_id[run.scan_id].source_ref)
    for r in scans:
        base = by_id.get(r.baseline_id or "")
        if base and r.overall_score is not None and base.overall_score is not None and r.overall_score > base.overall_score:
            activated.add(r.source_ref)
    return {"days": days, "per_day": [{"day": d, **v} for d, v in sorted(per_day.items())],
            "totals": {"scans": len(scans), "signups": len(signups), "views": sum(h.hits for h in hits),
                       "scanned_targets": len(targets), "activated_targets": len(activated),
                       "activation_rate": round(len(activated) / len(targets), 3) if targets else None},
            "feedback": {v: fb.count(v) for v in ("useful", "false_positive", "unclear")}}


def changelog() -> list[dict[str, Any]]:
    p: Path = get_settings().config_dir / "changelog.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else []
