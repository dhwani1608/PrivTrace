"""Breach Blast Radius: "what if this store leaked?", computed from the stored (redacted) scan result.

Works on `ScanResult.data_flow` + rule results only, so it needs no customer code and can run long
after the scan. Penalty amounts are statutory MAXIMA from `config/penalties.yaml`, each with its
citation, and always labelled "maximum statutory penalty, not a prediction".
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from privtrace.core.config import get_settings
from privtrace.models.enums import RuleStatus
from privtrace.models.results import ScanResult

# Relative harm weight per data category (for the exposure score; not a legal classification).
WEIGHTS = {"government_id": 10, "health": 10, "biometric": 10, "financial": 8, "credentials": 9, "children": 10,
           "location": 5, "contact": 3, "identity": 2, "demographic": 3, "request_body": 4, "model": 3}
SENSITIVE = {"government_id", "health", "biometric", "financial", "credentials", "children"}
_CHILD = re.compile(r"(^|_)(age|dob|date_of_birth|birth|child|minor|guardian|parent)(_|$)", re.I)
THIRD_PARTY = {"llm", "http", "analytics"}
DISCLAIMER = "Maximum statutory penalty, not a prediction. Engineering evidence, not legal advice."


class ExposedField(BaseModel):
    name: str
    category: str
    sensitive: bool
    weight: int


class Writer(BaseModel):
    code: str
    locations: list[str]


class AffectedRule(BaseModel):
    pack_id: str
    rule_id: str
    title: str
    status: str
    severity: str
    reference: str


class PenaltyLine(BaseModel):
    framework: str
    obligation: str
    reference: str
    max_amount: float
    currency: str
    turnover_pct: float | None = None
    verified: bool
    source_url: str
    why: str


class Suggestion(BaseModel):
    action: str
    fields: list[str]
    projected_score: int
    reduction: int


class BlastReport(BaseModel):
    store_id: str
    store: str
    kind: str
    third_party: bool
    fields: list[ExposedField]
    categories: list[str]
    writers: list[Writer]
    rules: list[AffectedRule]
    exposure_score: int = Field(description="0-100, weighted by data category")
    penalties: list[PenaltyLine]
    max_penalty_inr: float | None
    suggestions: list[Suggestion]
    disclaimer: str = DISCLAIMER


@lru_cache
def load_penalties() -> dict[str, Any]:
    p: Path = get_settings().config_dir / "penalties.yaml"
    return yaml.safe_load(p.read_text(encoding="utf-8")) if p.is_file() else {}


def list_stores(result: ScanResult) -> list[dict[str, Any]]:
    g = result.data_flow or {}
    nodes = {n["id"]: n for n in g.get("nodes", [])}
    out = []
    for n in nodes.values():
        if n["type"] != "sink":
            continue
        writers = [e for e in g.get("edges", []) if e["target"] == n["id"]]
        out.append({"id": n["id"], "label": n["label"], "kind": n.get("category"),
                    "writers": len(writers), "risky": any(e.get("risky") for e in writers)})
    return sorted(out, key=lambda s: (not s["risky"], s["label"]))


def _fields(result: ScanResult, store_id: str) -> tuple[list[ExposedField], list[Writer]]:
    g = result.data_flow or {}
    nodes = {n["id"]: n for n in g.get("nodes", [])}
    into = [e for e in g.get("edges", []) if e["target"] == store_id]
    writers, fields = [], {}
    for e in into:
        locs = set(e.get("locations", []))
        writers.append(Writer(code=nodes[e["source"]]["label"], locations=sorted(locs)))
        for src in g.get("edges", []):
            if src["target"] == e["source"] and locs & set(src.get("locations", [])):
                node = nodes[src["source"]]
                name = node["label"].split(" (")[0]
                cat = node.get("category") or "identity"
                if _CHILD.search(name):
                    cat = "children" if cat in ("identity", "demographic") else cat
                fields[name] = ExposedField(name=name, category=cat, sensitive=cat in SENSITIVE, weight=WEIGHTS.get(cat, 2))
    return sorted(fields.values(), key=lambda f: (-f.weight, f.name)), writers


def _score(fields: list[ExposedField], third_party: bool) -> int:
    raw = sum(f.weight for f in fields) * (1.3 if third_party else 1.0)
    return min(100, round(raw * 2))


def _suggest(kind: str, fields: list[ExposedField], third_party: bool) -> list[Suggestion]:
    base = _score(fields, third_party)
    out: list[Suggestion] = []
    verb = {"log": "Drop {f} from logs (log a user id instead)", "llm": "Redact {f} before it reaches the model",
            "http": "Stop sending {f} to the third party (or tokenise it)", "analytics": "Remove {f} from analytics events",
            "vector_store": "Embed redacted text; keep {f} out of vectors", "cache": "Cache an id instead of {f} (and set a TTL)",
            "db_write": "Encrypt or tokenise {f} at rest", "file_write": "Encrypt {f} in stored files"}.get(kind, "Minimise {f}")
    for f in [x for x in fields if x.sensitive] or fields[:3]:
        rest = [x for x in fields if x.name != f.name]
        if kind in ("db_write", "file_write"):  # encrypted data still exists, but a leak no longer exposes it in clear
            rest = rest + [f.model_copy(update={"weight": max(1, f.weight // 5)})]
        new = _score(rest, third_party)
        out.append(Suggestion(action=verb.format(f=f.name), fields=[f.name], projected_score=new, reduction=base - new))
    if len(out) > 1:
        names = [s.fields[0] for s in out]
        rest = [x for x in fields if x.name not in names]
        new = _score(rest, third_party)
        out.append(Suggestion(action="Apply all of the above", fields=names, projected_score=new, reduction=base - new))
    return sorted(out, key=lambda s: -s.reduction)


def simulate(result: ScanResult, store_id: str) -> BlastReport:
    stores = {s["id"]: s for s in list_stores(result)}
    if store_id not in stores:
        raise KeyError(store_id)
    st = stores[store_id]
    kind = st["kind"] or "db_write"
    third = kind in THIRD_PARTY
    fields, writers = _fields(result, store_id)
    locs = {loc for w in writers for loc in w.locations}
    rules = [AffectedRule(pack_id=r.pack_id, rule_id=r.rule_id, title=r.title, status=r.status.value, severity=r.severity.value,
                          reference=r.reference)
             for r in result.results if r.status in (RuleStatus.failed, RuleStatus.needs_review)
             and (any(f"{e.file}:{e.line}" in locs for e in r.evidence) or r.rule_id.startswith(("DPDP-BRE", "CERTIN-INC")))]
    status = {r.rule_id: r.status for r in result.results}
    cats = sorted({f.category for f in fields})
    penalties: list[PenaltyLine] = []
    pen = load_penalties()
    if "dpdp-2023" in result.packs and fields:
        cfg = pen.get("dpdp-2023", {})
        breach_gap = any(status.get(r) not in (None, RuleStatus.passed) for r in ("DPDP-BRE-01", "DPDP-BRE-02"))
        other = [r for r in rules if r.pack_id == "dpdp-2023" and r.status == "failed"]
        for item in cfg.get("items", []):
            cond = item["applies"]
            why = {"always": f"a breach of this store exposes {len(fields)} personal data field(s)",
                   "breach_process_gap": "the scan shows no complete breach-notification readiness (DPDP-BRE rules not passed)",
                   "children_data": "children's data (age / date of birth / guardian fields) reaches this store",
                   "other_failures": f"{len(other)} other failed DPDP rule(s) touch this store"}[cond]
            if (cond == "always" or (cond == "breach_process_gap" and breach_gap)
                    or (cond == "children_data" and "children" in cats) or (cond == "other_failures" and other)):
                penalties.append(PenaltyLine(framework="DPDP", obligation=item["obligation"], reference=item["reference"],
                                             max_amount=item["max_amount"], currency=cfg["currency"], verified=item["verified"],
                                             source_url=cfg["source_url"], why=why))
    if "gdpr-subset" in result.packs and fields:
        cfg = pen.get("gdpr-subset", {})
        for item in cfg.get("items", []):
            penalties.append(PenaltyLine(framework="GDPR", obligation=item["obligation"], reference=item["reference"],
                                         max_amount=item["max_amount"], currency=cfg["currency"],
                                         turnover_pct=item.get("turnover_pct"), verified=item["verified"],
                                         source_url=cfg["source_url"], why="EU personal data in scope"))
    inr = sum(p.max_amount for p in penalties if p.currency == "INR") or None
    return BlastReport(store_id=store_id, store=st["label"], kind=kind, third_party=third, fields=fields, categories=cats,
                       writers=writers, rules=rules, exposure_score=_score(fields, third), penalties=penalties,
                       max_penalty_inr=inr, suggestions=_suggest(kind, fields, third))
