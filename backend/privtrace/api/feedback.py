"""Real-user validation: feedback per finding, suggestions, precision per rule, share links."""

from __future__ import annotations

import secrets
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from privtrace.core.config import get_settings
from privtrace.core.redaction import redact
from privtrace.db.models import FeedbackRecord, ShareRecord, SuggestionRecord
from privtrace.models.results import ScanResult

Verdict = Literal["useful", "false_positive", "unclear"]


class FeedbackIn(BaseModel):
    rule_id: str = Field(max_length=40)
    pack_id: str = Field(max_length=60)
    verdict: Verdict
    finding_id: str | None = Field(default=None, max_length=32)
    comment: str = Field(default="", max_length=1000)


class SuggestionIn(BaseModel):
    text: str = Field(min_length=3, max_length=2000)


def save_feedback(sm: sessionmaker[Session], scan_id: str | None, fb: FeedbackIn) -> int:
    with sm() as s:
        rec = FeedbackRecord(scan_id=scan_id, pack_id=fb.pack_id, rule_id=fb.rule_id, finding_id=fb.finding_id,
                             verdict=fb.verdict, comment=redact(fb.comment.strip()))  # never store raw PII
        s.add(rec)
        s.commit()
        return rec.id


def save_suggestion(sm: sessionmaker[Session], text: str) -> int:
    with sm() as s:
        rec = SuggestionRecord(text=redact(text.strip()))
        s.add(rec)
        s.commit()
        return rec.id


def feedback_log_entries() -> list[dict[str, Any]]:
    p = get_settings().config_dir / "feedback_log.yaml"
    if not p.is_file():
        return []
    return list((yaml.safe_load(p.read_text(encoding="utf-8")) or {}).get("entries", []))


def feedback_summary(sm: sessionmaker[Session], limit: int = 50) -> dict[str, Any]:
    with sm() as s:
        fbs = s.scalars(select(FeedbackRecord).order_by(FeedbackRecord.created_at.desc())).all()
        sugg = s.scalars(select(SuggestionRecord).order_by(SuggestionRecord.created_at.desc()).limit(limit)).all()
    per_rule: dict[str, dict[str, int]] = defaultdict(lambda: {"useful": 0, "false_positive": 0, "unclear": 0})
    for f in fbs:
        per_rule[f.rule_id][f.verdict] += 1
    rows = []
    for rid, c in per_rule.items():
        judged = c["useful"] + c["false_positive"]
        rows.append({"rule_id": rid, **c, "total": sum(c.values()),
                     "precision": round(c["useful"] / judged, 3) if judged else None})
    rows.sort(key=lambda r: (r["precision"] if r["precision"] is not None else 2, -r["total"]))
    return {
        "total": len(fbs),
        "per_rule": rows,
        "recent": [{"at": f.created_at.isoformat(), "rule_id": f.rule_id, "verdict": f.verdict, "comment": f.comment}
                   for f in fbs[:limit] if f.comment],
        "suggestions": [{"at": s.created_at.isoformat(), "text": s.text} for s in sugg],
        "changes": feedback_log_entries(),
    }


# ------------------------------------------------------------------ share links
def create_share(sm: sessionmaker[Session], scan_id: str, days: int = 7) -> ShareRecord:
    days = max(1, min(days, 30))
    rec = ShareRecord(token=secrets.token_urlsafe(24), scan_id=scan_id,
                      expires_at=datetime.now(UTC) + timedelta(days=days))
    with sm() as s:
        s.add(rec)
        s.commit()
    return rec


def resolve_share(sm: sessionmaker[Session], token: str) -> str | None:
    with sm() as s:
        rec = s.get(ShareRecord, token)
        if rec is None:
            return None
        exp = rec.expires_at if rec.expires_at.tzinfo else rec.expires_at.replace(tzinfo=UTC)
        return rec.scan_id if exp > datetime.now(UTC) else None


def shareable(result: ScanResult) -> dict[str, Any]:
    """Read-only view: redacted evidence snippets stay; prompts, diffs and AI code suggestions go."""
    r = result.model_copy(deep=True)
    r.fix_all_prompt = None
    r.file_prompts = {}
    for f in r.findings:
        f.fix_prompt = None
    for rr in r.results:
        rr.fix_prompt = None
        rr.fix_diff = None
        if rr.ai:
            rr.ai.suggested_diff = None
        rr.evidence = [e.model_copy(update={"snippet": redact(e.snippet)}) for e in rr.evidence]
    data = r.model_dump(mode="json")
    data["shared"] = True
    return data


