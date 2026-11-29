"""Eval harness: golden vulnerable repos with labelled expectations.

Two independent measurements:
1. **Detection** (deterministic, model-independent): per-rule precision and recall against the
   labels in `evals/repos/*/expected.yaml`. These numbers do not move when the model changes.
2. **Autopilot** (per model): fix success rate (rule passes after the patch, no new findings, tests
   still pass), average attempts per fix, cost per successful fix (from logged token usage),
   latency. `templates` = deterministic templates only; any other entry is a Gemini model spec
   `id[@location]`, run agent-only so the number measures the model.

"When Gemini improves, our fix rate goes up and our detection results don't change."
"""

from __future__ import annotations

import json
from types import SimpleNamespace
import shutil
import tempfile
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from privtrace.core.config import get_settings
from privtrace.models.enums import RuleStatus

KEEP_HISTORY = 20


def evals_dir() -> Path:
    return get_settings().config_dir.parent / "evals"


class Case(BaseModel):
    name: str
    path: Path
    packs: list[str]
    expect_failed: list[str] = Field(default_factory=list)
    expect_not_failed: list[str] = Field(default_factory=list)
    expect_review: list[str] = Field(default_factory=list)


def load_cases(root: Path | None = None) -> list[Case]:
    root = root or evals_dir() / "repos"
    cases = []
    for d in sorted(p for p in root.iterdir() if (p / "expected.yaml").is_file()):
        data = yaml.safe_load((d / "expected.yaml").read_text(encoding="utf-8")) or {}
        cases.append(Case(name=d.name, path=d, **data))
    return cases


def _copy(case: Case, dest: Path) -> Path:
    shutil.copytree(case.path, dest, ignore=shutil.ignore_patterns("expected.yaml", "__pycache__"))
    return dest


def detection(cases: list[Case]) -> dict[str, Any]:
    from privtrace.scan import run_scan

    per_rule: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    review = {"expected": 0, "matched": 0}
    unlabelled: list[str] = []
    per_case = []
    with tempfile.TemporaryDirectory() as tmp:
        for c in cases:
            res, _ = run_scan(_copy(c, Path(tmp) / c.name), c.packs, fixes=False, prompts=False)
            status = {r.rule_id: r.status for r in res.results}
            failed = {rid for rid, st in status.items() if st == RuleStatus.failed}
            for rid in c.expect_failed:
                per_rule[rid]["tp" if rid in failed else "fn"] += 1
            for rid in c.expect_not_failed + c.expect_review:
                per_rule[rid]["fp" if rid in failed else "tn"] += 1
            for rid in c.expect_review:
                review["expected"] += 1
                review["matched"] += int(status.get(rid) == RuleStatus.needs_review)
            labelled = set(c.expect_failed) | set(c.expect_not_failed) | set(c.expect_review)
            unlabelled += [f"{c.name}:{rid}" for rid in sorted(failed - labelled)]
            per_case.append({"case": c.name, "score": res.overall_score, "failed": sorted(failed),
                             "missed": sorted(set(c.expect_failed) - failed),
                             "false_positives": sorted(failed & (set(c.expect_not_failed) | set(c.expect_review)))})
    tot = {k: sum(v[k] for v in per_rule.values()) for k in ("tp", "fp", "fn", "tn")}

    def ratio(a: int, b: int) -> float | None:
        return round(a / b, 3) if b else None

    return {
        "precision": ratio(tot["tp"], tot["tp"] + tot["fp"]),
        "recall": ratio(tot["tp"], tot["tp"] + tot["fn"]),
        "review_accuracy": ratio(review["matched"], review["expected"]),
        "totals": tot,
        "per_rule": {rid: {**v, "precision": ratio(v["tp"], v["tp"] + v["fp"]), "recall": ratio(v["tp"], v["tp"] + v["fn"])}
                     for rid, v in sorted(per_rule.items())},
        "unlabelled_failures": unlabelled,
        "cases": per_case,
    }


def autopilot_eval(cases: list[Case], model: str, *, credentials: Any = None, max_attempts: int = 2) -> dict[str, Any]:
    from privtrace.autopilot.agent import agent_factory
    from privtrace.autopilot.runner import run_autopilot

    templates = model == "templates"
    factory = (lambda: None) if templates else agent_factory(model, credentials=credentials)
    targets = fixed = attempts_fixed = 0
    cost = 0.0
    cost_estimate = False
    latencies: list[float] = []
    errors: list[str] = []
    per_case = []
    with tempfile.TemporaryDirectory() as tmp:
        for c in cases:
            if not c.expect_failed:
                continue
            root = _copy(c, Path(tmp) / f"{c.name}-{abs(hash(model)) % 10_000}")
            t0 = time.monotonic()
            try:
                rep = run_autopilot(root, c.packs, top=5, rule_ids=c.expect_failed, model_factory=factory,
                                    use_templates=templates, max_attempts=max_attempts)
            except Exception as e:  # one broken case must not stop the eval
                errors.append(f"{c.name}: {type(e).__name__}")
                continue
            latencies.append(time.monotonic() - t0)
            n_fixed = len(rep.fixed)
            targets += len(rep.targets)
            fixed += n_fixed
            attempts_fixed += sum(t.attempts for t in rep.fixed)
            case_cost = sum(u.get("cost_usd") or 0 for u in rep.usage)
            cost_estimate = cost_estimate or any(u.get("estimate", True) for u in rep.usage)
            cost += case_cost
            reasons = sorted({t.reason[:120] for t in rep.targets if t.status != "fixed"})
            per_case.append({"case": c.name, "targets": len(rep.targets), "fixed": n_fixed,
                             "before": rep.before_score, "after": rep.after_score, "cost_usd": round(case_cost, 6),
                             "not_fixed_reasons": reasons})
            errors += [r for r in reasons if "403" in r or "404" in r or "Error" in r][:1]
    from privtrace.ai.pricing import load_pricing
    from privtrace.ai.router import parse_model_spec

    priced = templates or bool((load_pricing().models.get(parse_model_spec(model)[0]) or SimpleNamespace(prices=[])).prices)
    if not priced:
        errors.insert(0, "no published price for this model: cost not computed")
    return {
        "model": model, "mode": "templates only" if templates else "agent only", "price_known": priced,
        "targets": targets, "fixed": fixed,
        "fix_rate": round(fixed / targets, 3) if targets else None,
        "avg_attempts_per_fix": round(attempts_fixed / fixed, 2) if fixed else None,
        "cost_usd": round(cost, 6) if priced else None,
        "cost_per_fix_usd": (round(cost / fixed, 6) if fixed else None) if priced else None,
        "cost_is_estimate": cost_estimate,
        "avg_latency_s": round(sum(latencies) / len(latencies), 1) if latencies else None,
        "errors": errors[:5], "cases": per_case,
    }


def scan_cost(cases: list[Case], *, credentials: Any = None) -> dict[str, Any] | None:
    """Real AI cost of a scan (classification + explanations) from logged usage_metadata."""
    from privtrace.ai.client import RoutedTransport
    from privtrace.ai.gateway import AIGateway
    from privtrace.ai.router import ai_available
    from privtrace.scan import run_scan

    if credentials is None and not ai_available():
        return None
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for c in cases:
            gw = AIGateway(RoutedTransport(credentials=credentials))
            t0 = time.monotonic()
            res, _ = run_scan(_copy(c, Path(tmp) / c.name), c.packs, fixes=True, prompts=False, ai=gw)
            cost = sum(u.get("cost_usd") or 0 for u in res.ai_usage)
            rows.append({"case": c.name, "loc": res.summary.lines_of_code, "calls": len(res.ai_usage),
                         "input_tokens": sum(u["input_tokens"] for u in res.ai_usage),
                         "output_tokens": sum(u["output_tokens"] for u in res.ai_usage),
                         "cost_usd": round(cost, 6), "seconds": round(time.monotonic() - t0, 1),
                         "models": sorted({u["model"] for u in res.ai_usage}), "error": res.ai_error})
    with_ai = [r for r in rows if r["calls"]]
    total_loc = sum(r["loc"] for r in with_ai)
    return {"cases": rows,
            "avg_cost_usd": round(sum(r["cost_usd"] for r in with_ai) / len(with_ai), 6) if with_ai else None,
            "cost_per_1k_loc_usd": round(sum(r["cost_usd"] for r in with_ai) / total_loc * 1000, 6) if total_loc else None}


def run_eval(models: list[str], *, credentials: Any = None, root: Path | None = None) -> dict[str, Any]:
    cases = load_cases(root)
    return {
        "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "cases": [c.name for c in cases],
        "detection": detection(cases),
        "scan_cost": scan_cost(cases, credentials=credentials),
        "autopilot": [autopilot_eval(cases, m, credentials=credentials) for m in models],
    }


def results_path() -> Path:
    return evals_dir() / "results.json"


def load_results() -> dict[str, Any]:
    p = results_path()
    if not p.is_file():
        return {"latest": None, "history": []}
    return json.loads(p.read_text(encoding="utf-8"))


def save_results(run: dict[str, Any]) -> None:
    data = load_results()
    history = [*(data.get("history") or []), {"run_at": run["run_at"], "precision": run["detection"]["precision"],
                                              "recall": run["detection"]["recall"],
                                              "autopilot": [{k: a[k] for k in ("model", "fix_rate", "cost_per_fix_usd")} for a in run["autopilot"]]}]
    results_path().parent.mkdir(parents=True, exist_ok=True)
    results_path().write_text(json.dumps({"latest": run, "history": history[-KEEP_HISTORY:]}, indent=2), encoding="utf-8")
    (evals_dir() / "RESULTS.md").write_text(render_markdown(run), encoding="utf-8")


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.0f}%"


def render_markdown(run: dict[str, Any]) -> str:
    d = run["detection"]
    out = [
        "# PrivTrace eval results", "",
        f"Run: {run['run_at']} · cases: {', '.join(run['cases'])}", "",
        "Generated by `privtrace eval`. Labels live in `evals/repos/*/expected.yaml` and were written from each",
        "fixture's intent, not from scanner output. No real personal data.", "",
        "## Detection (deterministic: independent of the model)", "",
        f"- **Precision {_pct(d['precision'])}**, **recall {_pct(d['recall'])}**, needs-review accuracy {_pct(d['review_accuracy'])} "
        f"(TP {d['totals']['tp']}, FP {d['totals']['fp']}, FN {d['totals']['fn']}, TN {d['totals']['tn']})",
        f"- Unlabelled failures (reported, not counted): {len(d['unlabelled_failures'])}", "",
        "| Rule | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|",
    ]
    out += [f"| `{rid}` | {v['tp']} | {v['fp']} | {v['fn']} | {_pct(v['precision'])} | {_pct(v['recall'])} |"
            for rid, v in d["per_rule"].items()]
    missed = [(c["case"], c["missed"], c["false_positives"]) for c in d["cases"] if c["missed"] or c["false_positives"]]
    if missed:
        out += ["", "Misses / false positives:", ""] + [f"- {n}: missed {m or '—'}, false positives {fp or '—'}" for n, m, fp in missed]
    out += ["", "## Autopilot fix rate per model", "",
            "A fix counts only if a deterministic re-scan shows the rule passing, nothing new is reported and tests pass.", "",
            "| Model | Mode | Fixed / targets | Fix rate | Avg attempts | Cost per fix (USD) | Avg latency | Notes |",
            "|---|---|---|---|---|---|---|---|"]
    for a in run["autopilot"]:
        cpf = "price not published" if a.get("price_known") is False else "—" if a["cost_per_fix_usd"] is None else f"${a['cost_per_fix_usd']:.4f}" + (" (est.)" if a["cost_is_estimate"] else "")
        note = "; ".join(a["errors"])[:120] or ""
        out.append(f"| `{a['model']}` | {a['mode']} | {a['fixed']} / {a['targets']} | {_pct(a['fix_rate'])} | "
                   f"{a['avg_attempts_per_fix'] or '—'} | {cpf} | {a['avg_latency_s'] or '—'} s | {note} |")
    sc = run.get("scan_cost")
    if sc:
        out += ["", "## AI cost of a scan (logged usage_metadata)", "",
                f"Average **${sc['avg_cost_usd']}** per scan, **${sc['cost_per_1k_loc_usd']}** per 1k lines of code.", "",
                "| Case | LOC | Gemini calls | Tokens in / out | Cost (USD) | Models |", "|---|---|---|---|---|---|"]
        out += [f"| {r['case']} | {r['loc']} | {r['calls']} | {r['input_tokens']} / {r['output_tokens']} | ${r['cost_usd']} | {', '.join(r['models'])} |"
                for r in sc["cases"]]
    out += ["", "_When Gemini improves, the agent rows go up; the detection table does not change._", ""]
    return "\n".join(out)
