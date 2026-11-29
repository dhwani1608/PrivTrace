"""FastAPI application: packs, checklist, scans, reports."""

from __future__ import annotations

import json
import re
import uuid

from fastapi import BackgroundTasks, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from privtrace import DISCLAIMER, __version__
from privtrace.api.feedback import (
    FeedbackIn,
    SuggestionIn,
    create_share,
    feedback_summary,
    resolve_share,
    save_feedback,
    save_suggestion,
    shareable,
)
from privtrace.api.gtm import WaitlistIn
from privtrace.api.jobs import load_result, run_autopilot_job, run_job
from privtrace.core.config import get_settings
from privtrace.db.models import AutopilotRecord, CertificateRecord, CiRunRecord, ScanRecord
from privtrace.db.session import get_sessionmaker
from privtrace.models.enums import CheckType, ManualAnswerValue
from privtrace.packs.loader import PackLoadError, load_packs, resolve_pack_ids
from privtrace.report.html_report import render_html
from privtrace.report.pdf_report import render_pdf

_GITHUB = re.compile(r"^https://github\.com/[\w.\-]+/[\w.\-]+?(\.git)?/?$")


class ScanStatus(BaseModel):
    scan_id: str
    status: str
    stage: str
    message: str
    source_type: str
    source_ref: str
    packs: list[str]
    overall_score: float | None = None
    risk_level: str | None = None
    baseline_id: str | None = None
    created_at: str


class AskRequest(BaseModel):
    question: str = Field(min_length=3, max_length=1000)


class NoticeRequest(BaseModel):
    languages: list[str] = Field(default_factory=lambda: ["en"])
    existing_notice: str | None = Field(default=None, max_length=50_000)


class AutopilotRequest(BaseModel):
    top: int = 3
    rule_ids: list[str] | None = None


def _status(rec: ScanRecord) -> ScanStatus:
    return ScanStatus(
        scan_id=rec.id, status=rec.status, stage=rec.stage, message=rec.message, source_type=rec.source_type,
        source_ref=rec.source_ref, packs=rec.packs.split(","), overall_score=rec.overall_score,
        risk_level=rec.risk_level, baseline_id=rec.baseline_id, created_at=rec.created_at.isoformat(),
    )


def create_app(sessionmaker_: sessionmaker[Session] | None = None, run_inline: bool = False) -> FastAPI:
    settings = get_settings()
    from privtrace.core.logging import setup_logging, trace_from_header, trace_id
    from privtrace.dispatch import dispatch_or_inline

    setup_logging()  # redaction filter always; JSON + trace ids on Cloud Run
    app = FastAPI(title="PrivTrace API", version=__version__, description="Multi-framework compliance scanner. " + DISCLAIMER)
    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST", "DELETE"], allow_headers=["*"],
    )

    def sm() -> sessionmaker[Session]:
        return sessionmaker_ or get_sessionmaker()

    def packs_or_500():
        try:
            return load_packs()
        except PackLoadError as e:
            raise HTTPException(500, str(e)) from e

    import os as _os

    from privtrace.api.gtm import RateLimiter, client_key

    free_scans = RateLimiter(int(_os.environ.get("PRIVTRACE_FREE_SCANS_PER_HOUR", "6")), 3600)

    @app.middleware("http")
    async def _trace(request: Request, call_next):
        token = trace_id.set(trace_from_header(request.headers.get("x-cloud-trace-context")))
        try:
            return await call_next(request)
        finally:
            trace_id.reset(token)

    @app.post("/internal/dispatch", include_in_schema=False)
    async def pubsub_push(request: Request, authorization: str | None = Header(None)) -> dict[str, object]:
        """Pub/Sub push endpoint (PRIVTRACE_DISPATCH=pubsub): verifies the push OIDC token, starts the Cloud Run Job."""
        import os

        from privtrace.dispatch import Dispatcher

        audience = os.environ.get("PRIVTRACE_PUSH_AUDIENCE")
        if not audience:
            raise HTTPException(404, "not found")
        try:
            from google.auth.transport import requests as ga_requests
            from google.oauth2 import id_token

            claims = id_token.verify_oauth2_token((authorization or "").removeprefix("Bearer ").strip(),
                                                  ga_requests.Request(), audience=audience)
            if claims.get("email") != os.environ.get("PRIVTRACE_PUSH_SA", claims.get("email")):
                raise ValueError("unexpected push identity")
        except Exception as e:
            raise HTTPException(401, "invalid push token") from e
        try:
            execution = Dispatcher().handle_push(await request.json())
        except ValueError as e:
            raise HTTPException(400, str(e)) from e  # 4xx: Pub/Sub sends it to the dead-letter topic
        return {"execution": execution}

    @app.get("/health")
    def health() -> dict[str, object]:
        return {"status": "ok", "version": __version__, "ai_configured": settings.gemini_configured}

    # Liveness: no I/O, so a slow or down database never gets a healthy instance killed.
    # Cloud Run reserves some public paths ending in "z"; probes reach the container directly,
    # and /live + /ready are the public aliases.
    @app.get("/healthz")
    @app.get("/live")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    # Readiness: reports each dependency. 503 only when the database (required for scans) is down.
    @app.get("/readyz")
    @app.get("/ready")
    def readyz() -> JSONResponse:
        from privtrace.ai.health import ai_status
        from privtrace.db.session import db_ready

        try:
            db_ok, db_msg = db_ready(sm())
        except Exception as e:  # engine creation itself failed
            db_ok, db_msg = False, type(e).__name__
        try:
            n_packs, packs_msg = len(load_packs()), "ok"
        except PackLoadError as e:
            n_packs, packs_msg = 0, str(e)[:200]
        checks = {
            "database": {"ok": db_ok, "detail": db_msg},
            "packs": {"ok": n_packs > 0, "detail": packs_msg, "count": n_packs},
            "ai": ai_status(settings),  # optional: never makes the service unready
        }
        ready = db_ok and n_packs > 0
        return JSONResponse({"status": "ready" if ready else "not_ready", "version": __version__, "checks": checks},
                            status_code=200 if ready else 503)

    @app.get("/api/packs")
    def list_packs() -> list[dict[str, object]]:
        return [p.summary() for p in packs_or_500().values()]

    @app.get("/api/profiles")
    def list_profiles() -> list[dict[str, object]]:
        from privtrace.packs.profiles import load_profiles

        return [p.model_dump() for p in load_profiles()]

    @app.get("/api/checklist")
    def checklist(packs: str) -> list[dict[str, object]]:
        all_packs = packs_or_500()
        try:
            ids = resolve_pack_ids(packs.split(","), all_packs)
        except PackLoadError as e:
            raise HTTPException(400, str(e)) from e
        out = []
        for pid in ids:
            p = all_packs[pid]
            for r in p.rules:
                if r.check_type in (CheckType.manual, CheckType.hybrid) and r.question:
                    out.append({"pack_id": pid, "pack": p.short_name, "rule_id": r.id, "title": r.title,
                                "question": r.question, "check_type": r.check_type.value,
                                "severity": r.severity.value, "reference": r.reference})
        return out

    @app.post("/api/scans", status_code=202)
    async def create_scan(
        request: Request,
        background: BackgroundTasks,
        packs: str = Form(...),
        github_url: str | None = Form(None),
        answers: str = Form("{}"),
        baseline_id: str | None = Form(None),
        use_ai: bool = Form(True),
        file: UploadFile | None = File(None),
    ) -> ScanStatus:
        all_packs = packs_or_500()
        try:
            ids = resolve_pack_ids(packs.split(","), all_packs)
        except PackLoadError as e:
            raise HTTPException(400, str(e)) from e
        if not ids:
            raise HTTPException(400, "select at least one pack")
        try:
            parsed = {k: ManualAnswerValue(v).value for k, v in json.loads(answers or "{}").items()}
        except (ValueError, AttributeError) as e:
            raise HTTPException(400, "answers must be a JSON object of rule_id -> yes|no|not_sure") from e

        zip_bytes: bytes | None = None
        if github_url and not free_scans.allow(client_key(request.headers.get("x-forwarded-for"),
                                                          request.client.host if request.client else None)):
            raise HTTPException(429, "Free scans are limited to a few per hour. Join the waitlist or install the GitHub App for more.")
        if github_url:
            if not _GITHUB.match(github_url.strip()):
                raise HTTPException(400, "only public https://github.com/<owner>/<repo> URLs are supported")
            source_type, source_ref = "github", github_url.strip()
        elif file is not None:
            limit = settings.max_upload_mb * 1024 * 1024
            zip_bytes = await file.read(limit + 1)
            if len(zip_bytes) > limit:
                raise HTTPException(413, f"upload larger than {settings.max_upload_mb} MB")
            if not zip_bytes.startswith(b"PK"):
                raise HTTPException(400, "upload must be a .zip file")
            source_type, source_ref = "zip", (file.filename or "upload.zip")[:200]
        else:
            raise HTTPException(400, "provide github_url or a zip file")

        scan_id = uuid.uuid4().hex[:12]
        with sm()() as s:
            if baseline_id and s.get(ScanRecord, baseline_id) is None:
                raise HTTPException(404, "baseline scan not found")
            rec = ScanRecord(id=scan_id, source_type=source_type, source_ref=source_ref, packs=",".join(ids),
                             answers_json=json.dumps(parsed), baseline_id=baseline_id)
            s.add(rec)
            s.commit()
            status = _status(rec)
        if run_inline:
            run_job(sm(), scan_id, zip_bytes, use_ai)
        else:
            dispatch_or_inline("scan", scan_id, lambda: run_job(sm(), scan_id, zip_bytes, use_ai),
                               lambda f: background.add_task(f), zip_bytes=zip_bytes, use_ai=use_ai)
        return status

    @app.post("/api/scans/{scan_id}/rescan", status_code=202)
    def rescan(scan_id: str, background: BackgroundTasks) -> ScanStatus:
        """Re-run a GitHub scan (after pushing fixes) and diff against the previous one."""
        with sm()() as s:
            prev = s.get(ScanRecord, scan_id)
            if prev is None:
                raise HTTPException(404, "scan not found")
            if prev.source_type != "github":
                raise HTTPException(400, "rescan of a ZIP upload needs a new upload with baseline_id")
            new_id = uuid.uuid4().hex[:12]
            rec = ScanRecord(id=new_id, source_type="github", source_ref=prev.source_ref, packs=prev.packs,
                             answers_json=prev.answers_json, baseline_id=prev.id)
            s.add(rec)
            s.commit()
            status = _status(rec)
        if run_inline:
            run_job(sm(), new_id)
        else:
            dispatch_or_inline("scan", new_id, lambda: run_job(sm(), new_id), lambda f: background.add_task(f))
        return status

    @app.get("/api/scans")
    def list_scans(limit: int = 20) -> list[ScanStatus]:
        with sm()() as s:
            recs = s.scalars(select(ScanRecord).order_by(ScanRecord.created_at.desc()).limit(min(limit, 100))).all()
            return [_status(r) for r in recs]

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str) -> ScanStatus:
        with sm()() as s:
            rec = s.get(ScanRecord, scan_id)
            if rec is None:
                raise HTTPException(404, "scan not found")
            return _status(rec)

    def _result_or_404(scan_id: str):
        res = load_result(sm(), scan_id)
        if res is None:
            raise HTTPException(404, "report not ready")
        return res

    @app.get("/api/scans/{scan_id}/report.json")
    def report_json(scan_id: str) -> Response:
        return JSONResponse(json.loads(_result_or_404(scan_id).model_dump_json()))

    @app.get("/api/scans/{scan_id}/report.html", response_class=HTMLResponse)
    def report_html(scan_id: str, download: bool = False) -> HTMLResponse:
        headers = {"Content-Disposition": f'attachment; filename="privtrace-{scan_id}.html"'} if download else {}
        return HTMLResponse(render_html(_result_or_404(scan_id)), headers=headers)

    @app.get("/api/scans/{scan_id}/report.pdf")
    def report_pdf(scan_id: str, download: bool = True) -> Response:
        disposition = "attachment" if download else "inline"
        return Response(render_pdf(_result_or_404(scan_id)), media_type="application/pdf",
                        headers={"Content-Disposition": f'{disposition}; filename="privtrace-{scan_id}.pdf"'})

    @app.delete("/api/scans/{scan_id}", status_code=204)
    def delete_scan(scan_id: str) -> Response:
        with sm()() as s:
            rec = s.get(ScanRecord, scan_id)
            if rec:
                s.delete(rec)
                s.commit()
        return Response(status_code=204)

    # ---------------- CI history (privtrace ci --upload) ----------------
    MAX_UPLOAD_BYTES = 2_000_000

    @app.post("/api/ci/runs", status_code=201)
    async def upload_ci_run(request: Request, authorization: str | None = Header(None)) -> dict[str, object]:
        import hmac

        from pydantic import ValidationError

        from privtrace.ci.report import CiReport

        token = settings.ci_upload_token
        if not token:
            raise HTTPException(503, "CI uploads are disabled on this server (set PRIVTRACE_CI_TOKEN)")
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "invalid or missing token")
        body = await request.body()
        if len(body) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "CI report too large")
        try:
            rep = CiReport.model_validate_json(body)  # unknown fields are dropped: only code-free metadata is kept
        except ValidationError as e:
            raise HTTPException(422, f"not a PrivTrace CI report: {e.errors()[0]['msg']}") from e
        repo = rep.context.repo or "local"
        rec = CiRunRecord(
            id=uuid.uuid4().hex[:12], repo=repo[:200], ref=(rep.context.ref or None), sha=rep.context.sha,
            pr_number=rep.context.pr_number, provider=rep.context.provider, passed=rep.gate.passed,
            overall_score=rep.overall.after, overall_delta=rep.overall.delta,
            new_count=rep.counts.get("new", 0), fixed_count=rep.counts.get("fixed", 0),
            report_json=rep.model_dump_json(),
        )
        with sm()() as s:
            s.add(rec)
            s.commit()
        return {"id": rec.id, "repo": repo, "passed": rep.gate.passed}

    def _run_summary(r: CiRunRecord) -> dict[str, object]:
        rep = json.loads(r.report_json)
        return {
            "id": r.id, "received_at": r.received_at.isoformat(), "repo": r.repo, "ref": r.ref, "sha": r.sha,
            "pr_number": r.pr_number, "provider": r.provider, "passed": r.passed,
            "overall_score": r.overall_score, "overall_delta": r.overall_delta,
            "new": r.new_count, "fixed": r.fixed_count,
            "packs": [{"pack_id": p["pack_id"], "short_name": p["short_name"], "score": p["after"], "delta": p["delta"]}
                      for p in rep.get("packs", [])],
            "reasons": rep.get("gate", {}).get("reasons", []),
            "run_url": rep.get("context", {}).get("run_url"),
        }

    @app.get("/api/ci/repos")
    def ci_repos() -> list[dict[str, object]]:
        with sm()() as s:
            recs = s.scalars(select(CiRunRecord).order_by(CiRunRecord.received_at.desc()).limit(2000)).all()
        seen: dict[str, dict[str, object]] = {}
        for r in recs:
            if r.repo not in seen:
                seen[r.repo] = {"repo": r.repo, "runs": 0, "last": _run_summary(r)}
            seen[r.repo]["runs"] = int(seen[r.repo]["runs"]) + 1  # type: ignore[arg-type]
        return list(seen.values())

    @app.get("/api/ci/runs")
    def ci_runs(repo: str, ref: str | None = None, limit: int = 100) -> list[dict[str, object]]:
        with sm()() as s:
            q = select(CiRunRecord).where(CiRunRecord.repo == repo)
            if ref:
                q = q.where(CiRunRecord.ref == ref)
            recs = s.scalars(q.order_by(CiRunRecord.received_at.desc()).limit(min(limit, 500))).all()
            return [_run_summary(r) for r in recs]

    # ---------------- Admin (AI Economics, evals) ----------------
    def require_admin(authorization: str | None) -> None:
        import hmac

        if not settings.admin_token:
            if settings.app_env == "local":
                return
            raise HTTPException(503, "admin pages are disabled on this server (set PRIVTRACE_ADMIN_TOKEN)")
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), settings.admin_token.encode()):
            raise HTTPException(401, "admin token required")

    @app.get("/api/admin/economics")
    def admin_economics(customers: int = 50, scans_per_month: int = 60, fixes_per_month: int = 10,
                        authorization: str | None = Header(None)) -> dict[str, object]:
        from privtrace.admin.economics import economics

        require_admin(authorization)
        return economics(sm(), customers=max(0, customers), scans_per_month=max(0, scans_per_month),
                         fixes_per_month=max(0, fixes_per_month))

    # ---------------- Feedback, suggestions, share links (real-user validation) ----------------
    @app.post("/api/scans/{scan_id}/feedback", status_code=201)
    def post_feedback(scan_id: str, body: FeedbackIn) -> dict[str, object]:
        with sm()() as s:
            if s.get(ScanRecord, scan_id) is None:
                raise HTTPException(404, "scan not found")
        return {"id": save_feedback(sm(), scan_id, body)}

    @app.post("/api/suggestions", status_code=201)
    def post_suggestion(body: SuggestionIn) -> dict[str, object]:
        return {"id": save_suggestion(sm(), body.text)}

    @app.get("/api/admin/feedback")
    def admin_feedback(authorization: str | None = Header(None)) -> dict[str, object]:
        require_admin(authorization)
        return feedback_summary(sm())

    @app.post("/api/scans/{scan_id}/share", status_code=201)
    def share_scan(scan_id: str, days: int = 7) -> dict[str, object]:
        if load_result(sm(), scan_id) is None:
            raise HTTPException(404, "report not ready")
        rec = create_share(sm(), scan_id, days)
        return {"token": rec.token, "expires_at": rec.expires_at.isoformat(),
                "url": f"{settings.public_base_url.rstrip('/')}/#share={rec.token}"}

    @app.get("/api/shared/{token}")
    def get_shared(token: str) -> Response:
        scan_id = resolve_share(sm(), token)
        res = load_result(sm(), scan_id) if scan_id else None
        if res is None:
            raise HTTPException(404, "this share link has expired or does not exist")
        return JSONResponse(shareable(res), headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})

    # ---------------- Breach Blast Radius ----------------
    @app.get("/api/scans/{scan_id}/stores")
    def scan_stores(scan_id: str) -> list[dict[str, object]]:
        from privtrace.blast.radius import list_stores

        return list_stores(_result_or_404(scan_id))

    @app.get("/api/scans/{scan_id}/blast")
    def blast_radius(scan_id: str, store: str) -> dict[str, object]:
        from privtrace.blast.radius import simulate

        try:
            return simulate(_result_or_404(scan_id), store).model_dump()
        except KeyError as e:
            raise HTTPException(404, "store not found in this scan's data-flow map") from e

    @app.get("/api/scans/{scan_id}/breach-notices")
    def breach_notice_drafts(scan_id: str, store: str, languages: str = "en,hi,gu") -> dict[str, object]:
        from privtrace.ai.gateway import gateway_from_settings
        from privtrace.blast.notices import breach_notices
        from privtrace.blast.radius import simulate

        langs = [x for x in languages.split(",") if x in ("en", "hi", "gu")] or ["en"]
        try:
            b = simulate(_result_or_404(scan_id), store)
        except KeyError as e:
            raise HTTPException(404, "store not found in this scan's data-flow map") from e
        ai = gateway_from_settings() if any(x != "en" for x in langs) else None
        if ai is not None:
            ai.max_calls = 6
        return breach_notices(b, langs, ai).model_dump()  # type: ignore[arg-type]

    # ---------------- Readiness, Ask PrivTrace, privacy notice ----------------
    @app.get("/api/scans/{scan_id}/readiness")
    def scan_readiness(scan_id: str) -> dict[str, object]:
        from privtrace.readiness import readiness

        return readiness(_result_or_404(scan_id))

    @app.post("/api/scans/{scan_id}/ask")
    def ask_privtrace(scan_id: str, body: AskRequest) -> dict[str, object]:
        from privtrace.ai.router import ai_available
        from privtrace.api.jobs import record_usage
        from privtrace.assistant import GeminiAssistantModel, ask

        res = _result_or_404(scan_id)
        if not ai_available():
            raise HTTPException(503, "Ask PrivTrace needs Gemini (Vertex AI or an API key) on this server")
        try:
            out = ask(res, body.question, GeminiAssistantModel())
        except Exception as e:  # model / quota errors: never leak details
            raise HTTPException(502, f"Gemini did not answer ({type(e).__name__}); try again") from e
        record_usage(sm(), [{**u, "task": "assistant"} for u in out.pop("usage", [])], scan_id=scan_id)
        return out

    @app.post("/api/scans/{scan_id}/privacy-notice")
    def privacy_notice(scan_id: str, body: NoticeRequest) -> dict[str, object]:
        from privtrace.ai.gateway import gateway_from_settings
        from privtrace.privacy_notice import generate

        langs = [x for x in body.languages if x in ("en", "hi", "gu")] or ["en"]
        ai = gateway_from_settings() if any(x != "en" for x in langs) else None
        return generate(_result_or_404(scan_id), langs, existing_notice=body.existing_notice, ai=ai).model_dump()

    @app.get("/api/admin/evals")
    def admin_evals(authorization: str | None = Header(None)) -> dict[str, object]:
        from privtrace.evals.harness import load_results

        require_admin(authorization)
        return load_results()

    # ---------------- Autopilot ----------------
    def _autopilot_out(r: AutopilotRecord) -> dict[str, object]:
        return {"id": r.id, "scan_id": r.scan_id, "status": r.status, "stage": r.stage, "message": r.message,
                "pr_url": r.pr_url, "created_at": r.created_at.isoformat(),
                "report": json.loads(r.report_json) if r.report_json else None, "pr_body": r.pr_body}

    @app.post("/api/scans/{scan_id}/autopilot", status_code=202)
    def start_autopilot(scan_id: str, body: AutopilotRequest, background: BackgroundTasks) -> dict[str, object]:
        with sm()() as s:
            scan = s.get(ScanRecord, scan_id)
            if scan is None:
                raise HTTPException(404, "scan not found")
            if scan.source_type != "github":
                raise HTTPException(400, "Autopilot needs a GitHub repository: uploaded code is deleted after the scan. "
                                         "Run `privtrace autopilot <path>` locally instead.")
            rec = AutopilotRecord(id=uuid.uuid4().hex[:12], scan_id=scan_id)
            s.add(rec)
            s.commit()
            out = _autopilot_out(rec)
        top = max(1, min(body.top, 10))
        if run_inline:
            run_autopilot_job(sm(), str(out["id"]), top, body.rule_ids)
        else:
            rid = str(out["id"])
            dispatch_or_inline("autopilot", rid, lambda: run_autopilot_job(sm(), rid, top, body.rule_ids),
                               lambda f: background.add_task(f), autopilot_top=top,
                               autopilot_rule_ids=",".join(body.rule_ids or []) or None)
        return out

    @app.get("/api/autopilot/{run_id}")
    def get_autopilot(run_id: str) -> dict[str, object]:
        with sm()() as s:
            rec = s.get(AutopilotRecord, run_id)
            if rec is None:
                raise HTTPException(404, "autopilot run not found")
            return _autopilot_out(rec)

    # ---------------- Erasure Proof Certificates ----------------
    def _trusted_key_ids() -> set[str]:
        from privtrace.verify.signing import LocalSigner

        ids = {settings.kms_key_version} if settings.kms_key_version else set()
        if settings.signing_key_file.exists():
            ids.add(LocalSigner(settings.signing_key_file).key_id)
        return ids

    def _load_cert(cert_id: str):
        from privtrace.verify.certificate import ErasureCertificate

        with sm()() as s:
            rec = s.get(CertificateRecord, cert_id)
            if rec is None:
                raise HTTPException(404, "certificate not found")
            return ErasureCertificate.model_validate_json(rec.cert_json)

    @app.post("/api/certificates", status_code=201)
    async def upload_certificate(request: Request, authorization: str | None = Header(None)) -> dict[str, object]:
        import hmac

        from pydantic import ValidationError

        from privtrace.verify.certificate import ErasureCertificate

        token = settings.ci_upload_token
        if not token:
            raise HTTPException(503, "certificate uploads are disabled on this server (set PRIVTRACE_CI_TOKEN)")
        if not hmac.compare_digest((authorization or "").removeprefix("Bearer ").strip().encode(), token.encode()):
            raise HTTPException(401, "invalid or missing token")
        body = await request.body()
        if len(body) > 200_000:
            raise HTTPException(413, "certificate too large")
        try:
            cert = ErasureCertificate.model_validate_json(body)
        except ValidationError as e:
            raise HTTPException(422, f"not an Erasure Proof Certificate: {e.errors()[0]['msg']}") from e
        if not cert.signature_valid():
            raise HTTPException(422, "signature does not verify")
        if cert.key_id not in _trusted_key_ids():
            raise HTTPException(422, "certificate was not signed by this server's key")
        with sm()() as s:
            if s.get(CertificateRecord, cert.cert_id) is None:
                s.add(CertificateRecord(id=cert.cert_id, issued_at=cert.issued_at, repo=cert.repo[:300],
                                        commit_sha=cert.commit_sha, key_id=cert.key_id, cert_json=cert.model_dump_json()))
                s.commit()
        return {"cert_id": cert.cert_id, "url": f"{settings.public_base_url.rstrip('/')}/verify/{cert.cert_id}"}

    @app.post("/api/certificates/verify")
    async def verify_any_certificate(request: Request) -> dict[str, object]:
        """Check any certificate JSON without storing it."""
        from pydantic import ValidationError

        from privtrace.verify.certificate import ErasureCertificate

        try:
            cert = ErasureCertificate.model_validate_json(await request.body())
        except ValidationError as e:
            raise HTTPException(422, "not an Erasure Proof Certificate") from e
        return {"cert_id": cert.cert_id, "signature_valid": cert.signature_valid(),
                "trusted_key": cert.key_id in _trusted_key_ids(), "key_kind": cert.key_kind, "result": cert.result}

    @app.get("/api/certificates")
    def list_certificates(limit: int = 50) -> list[dict[str, object]]:
        with sm()() as s:
            recs = s.scalars(select(CertificateRecord).order_by(CertificateRecord.issued_at.desc()).limit(min(limit, 200))).all()
            return [{"cert_id": r.id, "issued_at": r.issued_at.isoformat(), "repo": r.repo, "commit_sha": r.commit_sha} for r in recs]

    @app.get("/api/certificates/{cert_id}")
    def get_certificate(cert_id: str) -> dict[str, object]:
        cert = _load_cert(cert_id)
        return {**cert.model_dump(mode="json"), "verification": {
            "signature_valid": cert.signature_valid(), "trusted_key": cert.key_id in _trusted_key_ids()}}

    @app.get("/verify/{cert_id}", response_class=HTMLResponse)
    def public_verify_page(cert_id: str) -> HTMLResponse:
        from privtrace.verify.certificate import render_certificate_html

        cert = _load_cert(cert_id)
        return HTMLResponse(render_certificate_html(cert, trusted=cert.key_id in _trusted_key_ids(),
                                                    json_url=f"/api/certificates/{cert_id}"))

    # ---------------- Go-to-market: waitlist, stats, changelog, traction ----------------
    from privtrace.api.gtm import changelog, join_waitlist, leave_waitlist, public_stats, record_hit, traction

    @app.post("/api/waitlist", status_code=201)
    def waitlist_join(body: WaitlistIn) -> dict[str, str]:
        try:
            return join_waitlist(sm(), body)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.delete("/api/waitlist/{token}", status_code=204)
    def waitlist_leave(token: str) -> Response:
        if not leave_waitlist(sm(), token):
            raise HTTPException(404, "not found (already deleted?)")
        return Response(status_code=204)

    @app.post("/api/hit", status_code=204)
    def page_hit(body: dict[str, str]) -> Response:
        record_hit(sm(), str(body.get("path", "other"))[:40])  # no cookies, no IP, no user agent
        return Response(status_code=204)

    @app.get("/api/stats")
    def stats() -> dict[str, object]:
        return public_stats(sm())

    @app.get("/api/changelog")
    def get_changelog() -> list[dict[str, object]]:
        return changelog()

    @app.get("/api/state-of-dpdp")
    def state_of_dpdp() -> dict[str, object]:
        from privtrace.analytics import load_rows, state_of_readiness

        return state_of_readiness(load_rows(sm(), public_only=True))

    @app.get("/api/admin/traction")
    def admin_traction(days: int = 30, authorization: str | None = Header(None)) -> dict[str, object]:
        require_admin(authorization)
        return traction(sm(), max(1, min(days, 365)))

    # Path-based SPA routes (StaticFiles has no history fallback).
    for spa_path in ("/changelog", "/stats", "/state-of-dpdp", "/pricing"):
        def _spa(path: str = spa_path) -> Response:
            from fastapi.responses import FileResponse

            idx = settings.static_dir / "index.html" if settings.static_dir else None
            if idx is None or not idx.exists():
                raise HTTPException(404, "UI not built")
            return FileResponse(idx)

        app.add_api_route(spa_path, _spa, methods=["GET"], include_in_schema=False)

    # Single-container deploys (Render, HF Spaces): serve the built React UI from the same origin.
    # Mounted last so every /api and /health route above takes precedence.
    static_dir = settings.static_dir
    if static_dir and static_dir.is_dir() and (static_dir / "index.html").exists():
        app.mount("/", StaticFiles(directory=static_dir, html=True), name="ui")

    return app


app = create_app()
