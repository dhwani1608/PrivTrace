"""AI Economics: real cost per scan / per Autopilot fix from logged token usage (`ai_usage`)."""

from __future__ import annotations

import json
import statistics
from collections import defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from privtrace.ai.pricing import load_pricing
from privtrace.db.models import AIUsageRecord, AutopilotRecord, ScanMetricsRecord


def _stats(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {"n": 0, "avg": None, "median": None, "p90": None, "max": None}
    v = sorted(values)
    return {"n": len(v), "avg": round(statistics.fmean(v), 6), "median": round(statistics.median(v), 6),
            "p90": round(v[min(len(v) - 1, int(0.9 * len(v)))], 6), "max": round(v[-1], 6)}


def economics(sm: sessionmaker[Session], *, customers: int = 50, scans_per_month: int = 60,
              fixes_per_month: int = 10) -> dict[str, Any]:
    pricing = load_pricing()
    fx = pricing.fx.usd_inr
    with sm() as s:
        usage = s.scalars(select(AIUsageRecord)).all()
        metrics = s.scalars(select(ScanMetricsRecord)).all()
        runs = s.scalars(select(AutopilotRecord).where(AutopilotRecord.status == "done")).all()

    by_scan: dict[str, float] = defaultdict(float)
    by_run: dict[str, float] = defaultdict(float)
    groups: dict[tuple[str, str], dict[str, float]] = defaultdict(lambda: defaultdict(float))
    estimate = False
    for u in usage:
        cost = u.cost_usd or 0.0
        estimate = estimate or u.estimate or u.cost_usd is None
        if u.scan_id:
            by_scan[u.scan_id] += cost
        if u.autopilot_id:
            by_run[u.autopilot_id] += cost
        g = groups[(u.task, u.model)]
        g["calls"] += 1
        g["input_tokens"] += u.input_tokens
        g["output_tokens"] += u.output_tokens
        g["cached_tokens"] += u.cached_tokens
        g["cost_usd"] += cost
        g["latency_ms_total"] += u.latency_ms

    loc = {m.scan_id: m.lines_of_code for m in metrics}
    per_scan = list(by_scan.values())
    per_kloc = [c / loc[sid] * 1000 for sid, c in by_scan.items() if loc.get(sid)]

    per_fix: list[float] = []
    for r in runs:
        fixed = sum(1 for t in json.loads(r.report_json or "{}").get("targets", []) if t.get("status") == "fixed")
        if fixed and r.id in by_run:
            per_fix.append(by_run[r.id] / fixed)

    scan_avg = statistics.fmean(per_scan) if per_scan else 0.0
    fix_avg = statistics.fmean(per_fix) if per_fix else 0.0
    monthly_usd = customers * (scans_per_month * scan_avg + fixes_per_month * fix_avg)
    total_cost = sum(g["cost_usd"] for g in groups.values())
    return {
        "currency": {"usd_inr": fx, "fx_source": pricing.fx.source, "fx_retrieved_on": str(pricing.fx.retrieved_on)},
        "pricing": {"source_url": pricing.source_url, "retrieved_on": str(pricing.retrieved_on),
                    "contains_estimates": estimate},
        "totals": {"ai_calls": len(usage), "cost_usd": round(total_cost, 6), "cost_inr": round(total_cost * fx, 4),
                   "scans_with_ai": len(per_scan), "scans_total": len(metrics), "autopilot_runs": len(runs)},
        "per_scan_usd": _stats(per_scan),
        "per_scan_inr": _stats([c * fx for c in per_scan]),
        "per_autopilot_fix_usd": _stats(per_fix),
        "per_1k_loc_usd": _stats(per_kloc),
        "by_task_model": [
            {"task": t, "model": m, "calls": int(g["calls"]), "input_tokens": int(g["input_tokens"]),
             "output_tokens": int(g["output_tokens"]), "cached_tokens": int(g["cached_tokens"]),
             "cost_usd": round(g["cost_usd"], 6), "cost_inr": round(g["cost_usd"] * fx, 4),
             "share": round(g["cost_usd"] / total_cost, 4) if total_cost else 0.0,
             "avg_latency_ms": int(g["latency_ms_total"] / g["calls"]) if g["calls"] else 0}
            for (t, m), g in sorted(groups.items(), key=lambda kv: -kv[1]["cost_usd"])],
        "projection": {
            "customers": customers, "scans_per_month": scans_per_month, "fixes_per_month": fixes_per_month,
            "monthly_usd": round(monthly_usd, 2), "monthly_inr": round(monthly_usd * fx, 2),
            "formula": f"{customers} customers × ({scans_per_month} scans × avg scan cost + {fixes_per_month} Autopilot fixes × avg fix cost)",
        },
    }
