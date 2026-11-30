"""Scan job runner used by the API (and later by a Cloud Run Job).

Customer code lives only inside `workspace()`, which is deleted when the job ends.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from privtrace.ai.gateway import gateway_from_settings
from privtrace.db.models import ScanRecord
from privtrace.models.enums import ManualAnswerValue
from privtrace.models.results import ScanResult
from privtrace.scan import run_scan
from privtrace.scanner.fetch import FetchError, clone_github, extract_zip, workspace

log = logging.getLogger("privtrace.jobs")


def _update(sm: sessionmaker[Session], scan_id: str, **fields) -> None:
    with sm() as s:
        rec = s.get(ScanRecord, scan_id)
        if rec is None:
            return
        for k, v in fields.items():
            setattr(rec, k, v)
        s.commit()


def load_result(sm: sessionmaker[Session], scan_id: str | None) -> ScanResult | None:
    if not scan_id:
        return None
    with sm() as s:
        rec = s.get(ScanRecord, scan_id)
        if rec is None or not rec.result_json:
            return None
        return ScanResult.model_validate_json(rec.result_json)


def record_usage(sm: sessionmaker[Session], usage: list[dict], *, scan_id: str | None = None,
                 autopilot_id: str | None = None) -> None:
    from privtrace.db.models import AIUsageRecord

    if not usage:
        return
    with sm() as s:
        for u in usage:
            s.add(AIUsageRecord(
                scan_id=scan_id, autopilot_id=autopilot_id, task=str(u.get("task", "explain"))[:30],
                model=str(u.get("model") or "unknown")[:80], backend=str(u.get("backend") or "gemini_api")[:20],
                location=u.get("location"), input_tokens=int(u.get("input_tokens", 0)),
                output_tokens=int(u.get("output_tokens", 0)), cached_tokens=int(u.get("cached_tokens", 0)),
                latency_ms=int(u.get("latency_ms", 0)), cost_usd=u.get("cost_usd"), estimate=bool(u.get("estimate", True))))
        s.commit()


def record_scan_metrics(sm: sessionmaker[Session], scan_id: str, source_type: str, result: ScanResult) -> None:
    """Code-free metrics for economics and /stats; failures here never fail the scan."""
    from privtrace.db.models import ScanMetricsRecord
    from privtrace.models.enums import RuleStatus

    try:
        record_usage(sm, result.ai_usage, scan_id=scan_id)
        with sm() as s:
            s.merge(ScanMetricsRecord(
                scan_id=scan_id, source_type=source_type, packs=",".join(result.packs)[:500],
                lines_of_code=result.summary.lines_of_code, files_scanned=result.summary.files_scanned,
                duration_ms=result.summary.duration_ms, overall_score=result.overall_score,
                failed=sum(1 for r in result.results if r.status == RuleStatus.failed),
                needs_review=sum(1 for r in result.results if r.status == RuleStatus.needs_review),
                ai_calls=len(result.ai_usage), ai_cost_usd=sum(u.get("cost_usd") or 0 for u in result.ai_usage),
                rule_status_json=json.dumps({r.rule_id: r.status.value for r in result.results})))
            s.commit()
        table = os.environ.get("PRIVTRACE_BQ_TABLE")
        if table:  # anonymised export (no repo names, paths or code)
            from privtrace.analytics import anonymise, export_bigquery

            with sm() as s:
                export_bigquery([anonymise(s.get(ScanMetricsRecord, scan_id))], table)
    except Exception:  # pragma: no cover - metrics are best effort
        log.exception("could not record metrics for scan %s", scan_id)


def stage_messages(pack_ids: list[str]) -> dict[str, str]:
    """User-facing progress text, e.g. 'Checking 18 DPDP and 13 Security rules'."""
    from privtrace.packs.loader import load_packs

    try:
        packs = load_packs()
        parts = [f"{len(packs[p].rules)} {packs[p].short_name}" for p in pack_ids if p in packs]
    except Exception:  # pragma: no cover
        parts = []
    rules = (", ".join(parts[:-1]) + " and " + parts[-1]) if len(parts) > 1 else (parts[0] if parts else "the")
    return {
        "fetching": "Fetching code",
        "analyzing": "Parsing files and tracing personal-data flows",
        "evaluating": f"Checking {rules} rules",
        "explaining": "Writing plain-language explanations with Gemini (redacted snippets only)",
    }


def run_job(sm: sessionmaker[Session], scan_id: str, zip_bytes: bytes | None = None, use_ai: bool = True) -> None:
    with sm() as s:
        rec = s.get(ScanRecord, scan_id)
        if rec is None:
            return
        source_type, source_ref = rec.source_type, rec.source_ref
        packs = rec.packs.split(",")
        answers = {k: ManualAnswerValue(v) for k, v in json.loads(rec.answers_json or "{}").items()}
        baseline_id = rec.baseline_id

    stage = lambda name, msg: _update(sm, scan_id, status="running", stage=name, message=msg)  # noqa: E731
    try:
        with workspace() as ws:
            stage("fetching", "Fetching code")
            if source_type == "github":
                root = clone_github(source_ref, ws)
            else:
                zp = ws / "upload.zip"
                zp.write_bytes(zip_bytes or b"")
                root = extract_zip(zp, ws)
                zp.unlink(missing_ok=True)
            label = source_ref.rstrip("/").removesuffix(".git").rsplit("/", 1)[-1] if source_type == "github" else Path(source_ref).stem

            gateway = gateway_from_settings() if use_ai else None
            result, _ = run_scan(
                root, packs, answers, target_label=label, baseline=load_result(sm, baseline_id),
                ai=gateway, on_stage=lambda name: stage(name, stage_messages(packs).get(name, name)),
            )
        # workspace is gone here: only the redacted result remains
        result.scan_id = scan_id
        _update(sm, scan_id, status="done", stage="done", message="Scan complete",
                overall_score=result.overall_score, risk_level=result.risk_level.value,
                result_json=result.model_dump_json())
        record_scan_metrics(sm, scan_id, source_type, result)
    except FetchError as e:
        _update(sm, scan_id, status="error", stage="error", message=str(e))
    except Exception as e:  # never leak code or PII in the message
        log.exception("scan %s failed", scan_id)
        _update(sm, scan_id, status="error", stage="error", message=f"Scan failed ({type(e).__name__}).")


def _update_autopilot(sm: sessionmaker[Session], run_id: str, **fields) -> None:
    from privtrace.db.models import AutopilotRecord

    with sm() as s:
        rec = s.get(AutopilotRecord, run_id)
        if rec is None:
            return
        for k, v in fields.items():
            setattr(rec, k, v)
        s.commit()


def run_autopilot_job(sm: sessionmaker[Session], run_id: str, top: int = 3, rule_ids: list[str] | None = None) -> None:
    """Clone the scanned repo, run Autopilot in a sandbox, open a PR (GitHub App) or keep the PR text.

    Customer code exists only inside the workspace and the Autopilot sandbox; both are deleted.
    Only the redacted report (and the PR body) is stored.
    """
    from privtrace.ai.router import load_router
    from privtrace.autopilot.agent import agent_factory
    from privtrace.autopilot.pr import github_app_from_settings, render_pr_body, render_pr_title
    from privtrace.autopilot.runner import run_autopilot
    from privtrace.db.models import AutopilotRecord

    with sm() as s:
        run = s.get(AutopilotRecord, run_id)
        scan = s.get(ScanRecord, run.scan_id) if run else None
        if run is None or scan is None:
            return
        source_ref, packs = scan.source_ref, scan.packs.split(",")
        answers = {k: ManualAnswerValue(v) for k, v in json.loads(scan.answers_json or "{}").items()}

    def stage(msg: str) -> None:
        _update_autopilot(sm, run_id, status="running", stage=msg[:80])

    try:
        task = load_router().task("autopilot")
        factory = agent_factory()

        with workspace() as ws:
            stage("Fetching code")
            root = clone_github(source_ref, ws)
            report = run_autopilot(root, packs, top=top, rule_ids=rule_ids, answers=answers, model_factory=factory,
                                   max_steps=task.max_steps, label=source_ref.rstrip("/").rsplit("/", 1)[-1], on_stage=stage)
        pr_url = None
        message = f"{len(report.fixed)} of {len(report.targets)} finding group(s) fixed"
        gh = github_app_from_settings()
        if report.fixed and gh is not None:
            stage("Opening pull request")
            try:
                pr_url = gh.open_pr(source_ref, report).url
                message += " · PR opened"
            except Exception as e:  # app not installed on the repo, permissions...
                log.warning("autopilot PR failed (%s)", type(e).__name__)
                message += f" · PR not opened ({type(e).__name__}): install the PrivTrace GitHub App on the repo"
        elif report.fixed:
            message += " · no GitHub App configured: run `privtrace autopilot` locally for an applyable patch"
        record_usage(sm, report.usage, autopilot_id=run_id)
        _update_autopilot(sm, run_id, status="done", stage="done", message=message, pr_url=pr_url,
                          report_json=report.redacted().model_dump_json(),
                          pr_body=f"# {render_pr_title(report)}\n\n{render_pr_body(report)}")
    except FetchError as e:
        _update_autopilot(sm, run_id, status="error", stage="error", message=str(e))
    except Exception as e:  # never leak code or PII in the message
        log.exception("autopilot %s failed", run_id)
        _update_autopilot(sm, run_id, status="error", stage="error", message=f"Autopilot failed ({type(e).__name__}).")
