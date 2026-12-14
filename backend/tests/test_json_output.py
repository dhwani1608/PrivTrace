"""Phase 1 (agent-skills): JSON output schema contract.

Runs a real scan with --no-ai on demo-app and asserts:
- the JSON is valid and parseable
- every required top-level key is present
- findings[] entries have the documented fields
- results[] entries have the documented fields
- the score is in [0, 100] range
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from privtrace.scan import run_scan

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "demo-app"
pytestmark = pytest.mark.skipif(not DEMO.exists(), reason="demo-app not present")


@pytest.fixture(scope="module")
def scan_json():
    result, _ = run_scan(DEMO, ["dpdp", "security"])
    return json.loads(result.model_dump_json())


REQUIRED_TOP_LEVEL = {
    "scan_id", "created_at", "target", "packs", "overall_score",
    "risk_level", "pack_scores", "results", "findings", "summary",
    "data_flow", "manual_answers", "ai_used", "ai_model", "diff",
    "file_prompts", "fix_all_prompt", "suppressions", "disabled_rules",
    "scoring_formula", "disclaimer",
}

FINDING_FIELDS = {
    "id", "fingerprint", "pack_id", "rule_id", "title",
    "severity", "status", "file", "line", "function",
    "snippet", "detail",
}

RESULT_FIELDS = {
    "pack_id", "rule_id", "title", "status", "severity",
    "check_type", "reference", "why_it_matters", "remediation",
    "message", "evidence",
}

EVIDENCE_FIELDS = {"file", "line", "snippet", "detail"}

PACK_SCORE_FIELDS = {
    "pack_id", "name", "short_name", "score",
    "passed", "failed", "needs_review", "not_assessable",
}

SUMMARY_FIELDS = {
    "files_scanned", "python_files", "models_with_pii",
    "pii_sinks", "risky_flows", "lines_of_code", "duration_ms",
}


def test_top_level_keys_present(scan_json):
    missing = REQUIRED_TOP_LEVEL - scan_json.keys()
    assert not missing, f"missing top-level keys: {missing}"


def test_score_in_range(scan_json):
    score = scan_json["overall_score"]
    assert score is None or 0 <= score <= 100


def test_packs_list(scan_json):
    packs = scan_json["packs"]
    assert isinstance(packs, list)
    assert len(packs) >= 1
    assert all(isinstance(p, str) for p in packs)


def test_findings_schema(scan_json):
    findings = scan_json["findings"]
    assert isinstance(findings, list)
    for f in findings:
        missing = FINDING_FIELDS - f.keys()
        assert not missing, f"finding missing fields: {missing} in {f.get('rule_id')}"
        assert isinstance(f["file"], str)
        assert isinstance(f["line"], int)
        assert f["severity"] in ("critical", "high", "medium", "low"), f["severity"]
        assert f["status"] in ("failed", "needs_review"), f["status"]


def test_results_schema(scan_json):
    results = scan_json["results"]
    assert isinstance(results, list)
    assert len(results) >= 1
    for r in results:
        missing = RESULT_FIELDS - r.keys()
        assert not missing, f"result missing fields: {missing} in {r.get('rule_id')}"
        assert r["status"] in ("passed", "failed", "needs_review", "not_assessable"), r["status"]
        assert r["severity"] in ("critical", "high", "medium", "low"), r["severity"]
        assert r["check_type"] in ("automated", "hybrid", "manual"), r["check_type"]
        for ev in r.get("evidence", []):
            missing_ev = EVIDENCE_FIELDS - ev.keys()
            assert not missing_ev, f"evidence missing fields: {missing_ev}"
            assert isinstance(ev["file"], str)
            assert isinstance(ev["line"], int)


def test_pack_scores_schema(scan_json):
    pack_scores = scan_json["pack_scores"]
    assert isinstance(pack_scores, list)
    assert len(pack_scores) >= 1
    for ps in pack_scores:
        missing = PACK_SCORE_FIELDS - ps.keys()
        assert not missing, f"pack_score missing fields: {missing}"
        assert ps["score"] is None or 0 <= ps["score"] <= 100


def test_summary_schema(scan_json):
    summary = scan_json["summary"]
    missing = SUMMARY_FIELDS - summary.keys()
    assert not missing, f"summary missing fields: {missing}"
    assert summary["files_scanned"] >= 0
    assert summary["duration_ms"] >= 0


def test_findings_have_valid_locations(scan_json):
    for f in scan_json["findings"]:
        if f["file"]:
            assert not f["file"].startswith("/"), f"finding file should be repo-relative: {f['file']}"
        assert f["line"] >= 0


def test_risk_level_valid(scan_json):
    assert scan_json["risk_level"] in ("Low", "Medium", "High", "Critical")


def test_demo_app_has_failed_findings(scan_json):
    failed = [f for f in scan_json["findings"] if f["status"] == "failed"]
    assert len(failed) >= 3, f"expected ≥3 failed findings, got {len(failed)}"


def test_json_roundtrip(scan_json):
    text = json.dumps(scan_json)
    reloaded = json.loads(text)
    assert reloaded["scan_id"] == scan_json["scan_id"]
    assert reloaded["overall_score"] == scan_json["overall_score"]
