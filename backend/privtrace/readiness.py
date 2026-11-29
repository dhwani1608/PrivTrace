"""Readiness timeline: open findings grouped by the date each obligation applies.

Dates come from each rule's `effective_date` (or its pack's). Countdowns are computed from `today`,
never hardcoded.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from privtrace.models.enums import RuleStatus
from privtrace.models.results import ScanResult
from privtrace.packs.loader import load_packs


def readiness(result: ScanResult, today: date | None = None) -> dict[str, Any]:
    today = today or date.today()
    packs = load_packs()
    rule_date: dict[tuple[str, str], date | None] = {}
    for pid in result.packs:
        p = packs.get(pid)
        if p:
            for r in p.rules:
                rule_date[(pid, r.id)] = p.rule_effective_date(r)

    groups: dict[str, dict[str, Any]] = {}
    for r in result.results:
        if r.status not in (RuleStatus.failed, RuleStatus.needs_review):
            continue
        d = rule_date.get((r.pack_id, r.rule_id))
        key = d.isoformat() if d else "undated"
        g = groups.setdefault(key, {"date": key, "days_left": (d - today).days if d else None,
                                    "in_force": bool(d and d <= today), "failed": [], "needs_review": []})
        g["failed" if r.status == RuleStatus.failed else "needs_review"].append(
            {"pack_id": r.pack_id, "rule_id": r.rule_id, "title": r.title, "severity": r.severity.value})

    deadlines = []
    for pid in result.packs:
        p = packs.get(pid)
        if not p:
            continue
        nxt = p.next_effective_date(today)
        if nxt:
            open_ = sum(1 for r in result.results if r.pack_id == pid and r.status == RuleStatus.failed
                        and rule_date.get((pid, r.rule_id)) == nxt)
            deadlines.append({"pack_id": pid, "pack": p.short_name, "date": nxt.isoformat(), "days_left": (nxt - today).days,
                              "label": f"{p.short_name} obligations from {nxt.strftime('%d %b %Y')}", "failed_due": open_})
    ordered = sorted(groups.values(), key=lambda g: (g["date"] == "undated", g["date"]))
    return {"today": today.isoformat(), "deadlines": sorted(deadlines, key=lambda d: d["date"]), "groups": ordered}
