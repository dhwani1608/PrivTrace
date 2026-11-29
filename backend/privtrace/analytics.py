"""Anonymised scan metrics: BigQuery export and the "State of DPDP readiness" aggregate.

Rows carry no repository names, URLs, file paths, code or findings text: a salted hash of the scan id,
the day (not the time), size buckets, scores, counts and per-rule statuses. That is enough for score
trends and industry statistics, and useless for identifying a customer.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from privtrace.db.models import ScanMetricsRecord

BQ_API = "https://bigquery.googleapis.com/bigquery/v2"
SCHEMA = [  # bq mk --table <project>:<dataset>.scan_metrics deploy/bigquery_schema.json
    {"name": "scan_hash", "type": "STRING", "mode": "REQUIRED"},
    {"name": "scan_date", "type": "DATE", "mode": "REQUIRED"},
    {"name": "source_type", "type": "STRING"},
    {"name": "packs", "type": "STRING", "mode": "REPEATED"},
    {"name": "loc_bucket", "type": "STRING"},
    {"name": "overall_score", "type": "FLOAT"},
    {"name": "failed", "type": "INTEGER"},
    {"name": "needs_review", "type": "INTEGER"},
    {"name": "ai_calls", "type": "INTEGER"},
    {"name": "ai_cost_usd", "type": "FLOAT"},
    {"name": "rule_status", "type": "RECORD", "mode": "REPEATED",
     "fields": [{"name": "rule_id", "type": "STRING"}, {"name": "status", "type": "STRING"}]},
]


def loc_bucket(n: int) -> str:
    for limit, label in ((1_000, "<1k"), (10_000, "1k-10k"), (100_000, "10k-100k")):
        if n < limit:
            return label
    return "100k+"


def anonymise(m: ScanMetricsRecord, salt: str | None = None) -> dict[str, Any]:
    salt = salt or os.environ.get("PRIVTRACE_METRICS_SALT", "privtrace")
    created = m.created_at if isinstance(m.created_at, datetime) else datetime.fromisoformat(str(m.created_at))
    return {
        "scan_hash": hashlib.sha256(f"{salt}:{m.scan_id}".encode()).hexdigest()[:24],
        "scan_date": created.date().isoformat(),
        "source_type": m.source_type,
        "packs": [p for p in m.packs.split(",") if p],
        "loc_bucket": loc_bucket(m.lines_of_code),
        "overall_score": m.overall_score,
        "failed": m.failed, "needs_review": m.needs_review,
        "ai_calls": m.ai_calls, "ai_cost_usd": round(m.ai_cost_usd or 0.0, 6),
        "rule_status": [{"rule_id": k, "status": v} for k, v in sorted(json.loads(m.rule_status_json or "{}").items())],
    }


def export_bigquery(rows: list[dict[str, Any]], table: str, session: Any = None) -> int:
    """table = 'project.dataset.table'. Uses tabledata.insertAll (streaming) with ADC."""
    if not rows:
        return 0
    project, dataset, tbl = table.split(".")
    if session is None:
        import google.auth
        from google.auth.transport.requests import AuthorizedSession

        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/bigquery.insertdata"])
        session = AuthorizedSession(creds)
    body = {"kind": "bigquery#tableDataInsertAllRequest", "skipInvalidRows": False,
            "rows": [{"insertId": r["scan_hash"], "json": r} for r in rows]}
    resp = session.post(f"{BQ_API}/projects/{project}/datasets/{dataset}/tables/{tbl}/insertAll", json=body, timeout=60)
    resp.raise_for_status()
    errors = resp.json().get("insertErrors") or []
    if errors:
        raise RuntimeError(f"BigQuery rejected {len(errors)} row(s)")
    return len(rows)


def load_rows(sm: sessionmaker[Session], since: datetime | None = None, *, public_only: bool = False) -> list[ScanMetricsRecord]:
    with sm() as s:
        q = select(ScanMetricsRecord)
        if since:
            q = q.where(ScanMetricsRecord.created_at >= since)
        if public_only:
            q = q.where(ScanMetricsRecord.source_type == "github")
        return list(s.scalars(q).all())


def state_of_readiness(rows: list[ScanMetricsRecord], pack: str = "dpdp-2023", min_scans: int = 5) -> dict[str, Any]:
    """Aggregate over public scans only. Below `min_scans` nothing per-rule is published (k-anonymity)."""
    scoped = [r for r in rows if pack in r.packs.split(",")]
    n = len(scoped)
    out: dict[str, Any] = {"pack": pack, "scans": n, "published": n >= min_scans}
    if not n:
        return out
    scores = sorted(r.overall_score for r in scoped if r.overall_score is not None)
    fail_counts: Counter[str] = Counter()
    seen: Counter[str] = Counter()
    for r in scoped:
        for rid, st in json.loads(r.rule_status_json or "{}").items():
            if st in ("passed", "failed"):
                seen[rid] += 1
                fail_counts[rid] += st == "failed"
    out["median_score"] = scores[len(scores) // 2] if scores else None
    out["share_below_50"] = round(sum(1 for s in scores if s < 50) / len(scores), 3) if scores else None
    if out["published"]:
        out["top_failures"] = [{"rule_id": rid, "fail_rate": round(fail_counts[rid] / seen[rid], 3), "scans": seen[rid]}
                               for rid, _ in fail_counts.most_common(8) if seen[rid] >= min_scans]
        by_size: dict[str, list[float]] = defaultdict(list)
        for r in scoped:
            if r.overall_score is not None:
                by_size[loc_bucket(r.lines_of_code)].append(r.overall_score)
        out["median_by_size"] = {k: sorted(v)[len(v) // 2] for k, v in sorted(by_size.items())}
    return out
