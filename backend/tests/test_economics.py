"""Milestone 3: model router, cost meter, AI Economics API, Batch API path, eval harness."""

from __future__ import annotations

import json
from datetime import date
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from privtrace.ai.gateway import AIGateway
from privtrace.ai.pricing import cost_of, load_pricing
from privtrace.ai.router import load_router, parse_model_spec
from privtrace.ai.schemas import ClassificationResponse, FindingExplanation
from privtrace.db.session import make_engine


def _sm():
    return sessionmaker(bind=make_engine("sqlite:///:memory:"), expire_on_commit=False)


# ------------------------------------------------------------------ router
def test_router_resolves_per_backend_and_overrides(monkeypatch):
    r = load_router()
    v = r.resolve("explain", "vertex")
    assert v.model == "gemini-3.5-flash-lite" and v.location == "asia-south1"
    g = r.resolve("autopilot", "gemini_api")
    assert g.model == "gemini-3.1-pro-preview" and g.location is None
    monkeypatch.setenv("PRIVTRACE_MODEL_AUTOPILOT", "gemini-3.1-pro-preview@global")
    o = r.resolve("autopilot", "vertex")
    assert (o.model, o.location) == ("gemini-3.1-pro-preview", "global")
    assert parse_model_spec("m@us-central1") == ("m", "us-central1")


def test_no_model_ids_hardcoded_in_ai_code():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "privtrace"
    for f in [*root.glob("ai/*.py"), *root.glob("autopilot/*.py")]:
        assert "gemini-" not in f.read_text(encoding="utf-8"), f"model id hardcoded in {f.name}"


# ------------------------------------------------------------------ pricing
def test_pricing_has_official_source_and_date():
    p = load_pricing()
    assert p.source_url.startswith("https://") and p.retrieved_on <= date.today()
    assert p.fx.usd_inr > 50 and p.fx.source_url.startswith("https://")


def test_cost_uses_date_window_cache_and_batch():
    dec = cost_of("gemini-3.8-flash", 1_000_000, 1_000_000, day=date(2026, 12, 15))
    jan = cost_of("gemini-3.8-flash", 1_000_000, 1_000_000, day=date(2027, 1, 2))
    assert dec.usd == pytest.approx(0.75 + 3.75) and jan.usd == pytest.approx(1.50 + 7.50)
    cached = cost_of("gemini-3.8-flash", 1_000_000, 0, cached_tokens=1_000_000, day=date(2026, 12, 15))
    assert cached.usd == pytest.approx(0.075)
    batch = cost_of("gemini-3.5-flash-lite", 1_000_000, 1_000_000, batch=True)
    assert batch.usd == pytest.approx(0.15 + 1.25) and batch.estimate is False
    assert cost_of("gemini-3.5-flash-lite", 10, 10, backend="vertex").estimate is True  # Vertex price assumed
    assert cost_of("unknown-model", 10, 10).usd is None


# ------------------------------------------------------------------ usage recording
class MeteredTransport:
    model = "gemini-3.5-flash-lite"

    def __init__(self):
        self.tasks: list[str] = []
        self.last_usage = None

    def generate_json(self, prompt, schema, task="explain"):
        self.tasks.append(task)
        self.last_usage = {"task": task, "model": "gemini-3.5-flash-lite", "backend": "gemini_api", "location": None,
                           "latency_ms": 12, "input_tokens": 1000, "output_tokens": 100, "cached_tokens": 200}
        if schema is ClassificationResponse:
            return json.dumps({"items": []})
        return json.dumps({"explanation": "e", "suggested_fix": "f", "suggested_diff": None})


def test_gateway_routes_tasks_and_meters_every_response():
    t = MeteredTransport()
    gw = AIGateway(t)
    gw._send("PROMPT-TEXT-ONE", ClassificationResponse, task="classify")
    gw._send("PROMPT-TEXT-TWO", FindingExplanation, task="explain")
    assert t.tasks == ["classify", "explain"]
    assert [u["task"] for u in gw.usage] == ["classify", "explain"]
    u = gw.usage[0]
    expected = (800 * 0.30 + 200 * 0.03 + 100 * 2.50) / 1e6
    assert u["cost_usd"] == pytest.approx(expected) and u["estimate"] is False
    assert "PROMPT-TEXT" not in json.dumps(gw.usage)  # no prompt text in usage records


# ------------------------------------------------------------------ economics API
def test_economics_endpoint(monkeypatch):
    from privtrace.api.jobs import record_scan_metrics, record_usage
    from privtrace.api.main import create_app
    from privtrace.core.config import get_settings
    from privtrace.db.models import AutopilotRecord
    from privtrace.models.enums import RiskLevel
    from privtrace.models.results import ScanResult, ScanSummary

    sm = _sm()
    for i, (loc, cost) in enumerate([(1000, 0.004), (2000, 0.006)]):
        res = ScanResult(scan_id=f"s{i}", target="t", packs=["dpdp-2023"], overall_score=50.0, risk_level=RiskLevel.high,
                         pack_scores=[], results=[], summary=ScanSummary(lines_of_code=loc),
                         ai_usage=[{"task": "explain", "model": "gemini-3.5-flash-lite", "input_tokens": 10, "output_tokens": 5,
                                    "cached_tokens": 0, "cost_usd": cost, "estimate": False}])
        record_scan_metrics(sm, f"s{i}", "github", res)
    with sm() as s:
        s.add(AutopilotRecord(id="a1", scan_id="s0", status="done",
                              report_json=json.dumps({"targets": [{"status": "fixed"}, {"status": "fixed"}, {"status": "gave_up"}]})))
        s.commit()
    record_usage(sm, [{"task": "autopilot", "model": "gemini-3.5-flash", "input_tokens": 5000, "output_tokens": 500,
                       "cost_usd": 0.02, "estimate": True}], autopilot_id="a1")

    monkeypatch.setenv("PRIVTRACE_ADMIN_TOKEN", "adm")
    get_settings.cache_clear()
    try:
        c = TestClient(create_app(sessionmaker_=sm))
        assert c.get("/api/admin/economics").status_code == 401
        e = c.get("/api/admin/economics?customers=10&scans_per_month=100&fixes_per_month=5",
                  headers={"Authorization": "Bearer adm"}).json()
    finally:
        get_settings.cache_clear()
    assert e["per_scan_usd"]["n"] == 2 and e["per_scan_usd"]["avg"] == pytest.approx(0.005)
    assert e["per_autopilot_fix_usd"]["avg"] == pytest.approx(0.01)
    assert e["per_1k_loc_usd"]["avg"] == pytest.approx(0.0035)
    assert e["projection"]["monthly_usd"] == pytest.approx(10 * (100 * 0.005 + 5 * 0.01))
    assert e["projection"]["monthly_inr"] == pytest.approx(e["projection"]["monthly_usd"] * e["currency"]["usd_inr"], rel=1e-3)
    assert {row["task"] for row in e["by_task_model"]} == {"explain", "autopilot"}
    assert e["pricing"]["contains_estimates"] is True


# ------------------------------------------------------------------ Batch API (fake client)
def test_batch_enrich_attaches_explanations_at_batch_price(tmp_path):
    from privtrace.ai.batch import batch_enrich
    from privtrace.packs.loader import load_packs
    from privtrace.scan import run_scan

    (tmp_path / "a.py").write_text("import logging\nlog = logging.getLogger(__name__)\ndef f(email):\n    log.info('x %s', email)\n")
    result, _ = run_scan(tmp_path, ["dpdp"], prompts=False)
    packs = [load_packs()["dpdp-2023"]]

    class Batches:
        def __init__(self):
            self.created = None

        def create(self, model, src, config):
            self.created = (model, src)
            return SimpleNamespace(name="batches/1", state=SimpleNamespace(name="JOB_STATE_PENDING"))

        def get(self, name):
            n = len(self.created[1])
            resp = SimpleNamespace(text=json.dumps({"explanation": "Batch says hi", "suggested_fix": "redact", "suggested_diff": None}),
                                   usage_metadata=SimpleNamespace(prompt_token_count=1000, candidates_token_count=100,
                                                                  cached_content_token_count=0, thoughts_token_count=0))
            return SimpleNamespace(name=name, state=SimpleNamespace(name="JOB_STATE_SUCCEEDED"),
                                   dest=SimpleNamespace(inlined_responses=[SimpleNamespace(response=resp)] * n))

    client = SimpleNamespace(batches=Batches())
    statuses = [(r.rule_id, r.status) for r in result.results]
    n = batch_enrich(result, packs, tmp_path, client, gateway=AIGateway(MeteredTransport()), sleep=lambda s: None)
    assert n >= 1 and result.ai_used
    assert [(r.rule_id, r.status) for r in result.results] == statuses
    assert any(r.ai and r.ai.explanation == "Batch says hi" for r in result.results)
    assert all(u["batch"] for u in result.ai_usage)
    for req in client.batches.created[1]:
        assert "@" not in str(req.contents) or "[REDACTED" in str(req.contents)


# ------------------------------------------------------------------ eval harness
def test_eval_detection_meets_labels():
    from privtrace.evals.harness import detection, load_cases

    cases = load_cases()
    assert len(cases) >= 5
    d = detection(cases)
    assert d["precision"] >= 0.9 and d["recall"] >= 0.9, d["cases"]
    assert d["review_accuracy"] == 1.0


def test_eval_templates_autopilot_and_report(tmp_path):
    from privtrace.evals.harness import autopilot_eval, load_cases, render_markdown

    cases = [c for c in load_cases() if c.name == "fastapi-pii"]
    a = autopilot_eval(cases, "templates")
    assert a["targets"] >= 1 and a["fixed"] >= 1 and a["cost_usd"] == 0
    md = render_markdown({"run_at": "now", "cases": ["fastapi-pii"], "autopilot": [a],
                          "detection": {"precision": 1, "recall": 1, "review_accuracy": 1, "totals": {"tp": 1, "fp": 0, "fn": 0, "tn": 0},
                                        "per_rule": {}, "unlabelled_failures": [], "cases": []}})
    assert "Fix rate" in md and "templates" in md
