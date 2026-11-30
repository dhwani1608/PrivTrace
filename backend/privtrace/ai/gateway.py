"""The ONLY path from PrivTrace to Gemini.

Guarantees, enforced here and tested in tests/test_ai.py:
- Every prompt is redacted (Aadhaar, PAN, email, phone, cards, secrets, ...).
- Code is sent as snippets of at most `max_lines` lines around a finding, never whole files.
- Responses are validated against Pydantic schemas; invalid responses are dropped.
- AI output is attached as `AIEnrichment` (no status field) and cannot change a rule result.
- Any failure (no key, network, quota, bad JSON) degrades gracefully: the scan completes.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel, ValidationError

from privtrace.ai import health, prompts
from privtrace.ai.client import Transport
from privtrace.ai.schemas import AIClassificationNote, ClassificationResponse, FindingExplanation
from privtrace.core.config import Settings, get_settings
from privtrace.core.redaction import contains_unredacted_pii, redact
from privtrace.models.enums import RuleStatus
from privtrace.models.results import AIEnrichment, RuleResult
from privtrace.packs.schema import Pack
from privtrace.scanner.facts import CodeFacts

log = logging.getLogger("privtrace.ai")

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class UnsafePayloadError(RuntimeError):
    pass


# HTTP codes after which every further call in this scan would fail the same way.
FATAL_CODES = {400: "bad request (check GEMINI_MODEL / request config)", 401: "unauthenticated (check the API key)",
               403: "permission denied or billing problem", 404: "model not found (check GEMINI_MODEL)"}
RETRY_CODES = {429, 500, 502, 503, 504}


def error_info(e: Exception) -> tuple[int | None, str]:
    """(HTTP-ish code, short redacted message) from a google-genai error, never the prompt."""
    code = getattr(e, "code", None)
    if not isinstance(code, int):
        code = getattr(e, "status_code", None) if isinstance(getattr(e, "status_code", None), int) else None
    msg = getattr(e, "message", None) or (str(e) if code is not None else "")
    return code, " ".join(redact(str(msg)).split())[:240]


class AIGateway:
    def __init__(self, transport: Transport, *, max_lines: int = 40, max_calls: int = 10,
                 max_retries: int = 2, sleep: Callable[[float], None] = time.sleep):
        self.transport = transport
        self.max_lines = max_lines
        self.max_calls = max_calls
        self.max_retries = max_retries
        self._sleep = sleep
        self.calls = 0
        self.errors = 0
        # Circuit breaker: set after an auth/permission/not-found error; no more calls this scan.
        self.disabled_reason: str | None = None
        self.last_error: dict[str, object] | None = None
        # One record per successful response: task, model, tokens, latency, cost (the AI cost meter).
        self.usage: list[dict[str, object]] = []
        import inspect

        try:
            self._task_kw = "task" in inspect.signature(transport.generate_json).parameters
        except (TypeError, ValueError):  # pragma: no cover
            self._task_kw = False

    # ---------------- safety choke point ----------------
    def guard(self, prompt: str) -> str:
        safe = redact(prompt)
        if contains_unredacted_pii(safe):  # redaction must be a fixed point
            raise UnsafePayloadError("prompt still contains identifiers after redaction")
        return safe

    def _record_usage(self, task: str) -> None:
        from privtrace.ai.pricing import cost_of

        u = getattr(self.transport, "last_usage", None)
        if not u:
            return
        c = cost_of(str(u["model"]), int(u["input_tokens"]), int(u["output_tokens"]), int(u["cached_tokens"]),
                    backend=str(u.get("backend", "gemini_api")))
        self.usage.append({**u, "task": u.get("task", task), "cost_usd": c.usd, "estimate": c.estimate})
        self.transport.last_usage = None  # type: ignore[attr-defined]

    def _send(self, prompt: str, schema: type[BaseModel], task: str = "explain") -> BaseModel | None:
        if self.disabled_reason or self.calls >= self.max_calls:
            return None
        self.calls += 1
        safe = self.guard(prompt)
        for attempt in range(self.max_retries + 1):
            try:
                if self._task_kw:
                    raw = self.transport.generate_json(safe, schema, task=task)  # type: ignore[call-arg]
                else:
                    raw = self.transport.generate_json(safe, schema)
                health.record_ok()
                self._record_usage(task)
                return schema.model_validate_json(raw)
            except (ValidationError, ValueError) as e:
                self.errors += 1
                log.warning("AI response rejected (%s)", type(e).__name__)
                return None
            except Exception as e:  # network, quota, auth...
                self.errors += 1
                code, msg = error_info(e)
                self.last_error = {"type": type(e).__name__, "code": code, "message": msg}
                health.record_error(code, type(e).__name__, msg)
                if code in FATAL_CODES:
                    self.disabled_reason = f"{code} {FATAL_CODES[code]}: {msg}"
                    log.error("AI disabled for the rest of this scan: %s (%s) code=%s message=%s",
                              FATAL_CODES[code], type(e).__name__, code, msg)
                    return None
                if code in RETRY_CODES and attempt < self.max_retries:
                    delay = 2.0 ** attempt
                    log.warning("AI call failed (%s) code=%s; retrying in %.0fs", type(e).__name__, code, delay)
                    self._sleep(delay)
                    continue
                log.warning("AI call failed (%s) code=%s message=%s; continuing without AI output",
                            type(e).__name__, code, msg)
                return None
        return None

    def snippet(self, root: Path, rel: str, line: int) -> str:
        """≤ max_lines lines around `line`, redacted. Never a whole file unless it is that short."""
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return ""
        half = self.max_lines // 2
        start = max(0, line - 1 - half)
        chunk = lines[start : start + self.max_lines]
        return redact("\n".join(chunk))

    # ---------------- (a) classify ambiguous fields ----------------
    def classify(self, facts: CodeFacts, root: Path, limit: int = 25) -> list[AIClassificationNote]:
        seen: dict[str, tuple[str, int, str]] = {}
        for m in facts.models:
            for f in m.ambiguous_fields:
                seen.setdefault(f, (m.file, m.line, f"field of model {m.name}"))
        for loc in facts.ambiguous_names:
            name = loc.snippet.split("=")[0].strip().split(" ")[-1] if "=" in loc.snippet else None
            if name and name.isidentifier():
                seen.setdefault(name, (loc.file, loc.line, loc.snippet[:160]))
        if not seen:
            return []
        items = list(seen.items())[:limit]
        text = "\n".join(f"- {n}  ({file}:{line}) context: {ctx}" for n, (file, line, ctx) in items)
        resp = self._send(prompts.CLASSIFY.format(items=text), ClassificationResponse, task="classify")
        if not isinstance(resp, ClassificationResponse):
            return []
        notes = []
        for it in resp.items:
            if it.is_personal_data and it.name in seen and it.category not in ("none", ""):
                file, line, _ = seen[it.name]
                notes.append(AIClassificationNote(name=it.name, category=it.category, reason=it.reason, file=file, line=line))
        return notes

    # ---------------- (b) explain + (c) suggest fixes ----------------
    def explain_prompt(self, result: RuleResult, framework: str, root: Path) -> str:
        ev = result.evidence[0] if result.evidence else None
        snippet = self.snippet(root, ev.file, ev.line) if ev else ""
        return prompts.EXPLAIN.format(
            title=result.title, framework=framework, reference=result.reference, message=result.message,
            location=f"{ev.file}:{ev.line}" if ev else "n/a", snippet=snippet or "(no code location)",
            fix_instruction=prompts.FIX_TEXT_ONLY if result.fix_diff else prompts.FIX_WITH_DIFF,
        )

    def enrichment(self, result: RuleResult, resp: FindingExplanation, model: str | None) -> AIEnrichment:
        return AIEnrichment(
            explanation=redact(resp.explanation),
            suggested_fix=redact(resp.suggested_fix) or None,
            suggested_diff=None if result.fix_diff else (redact(resp.suggested_diff) if resp.suggested_diff else None),
            model=model,
        )

    def explain_targets(self, results: list[RuleResult], packs: list[Pack], max_explanations: int = 8) -> dict[str, list[RuleResult]]:
        """Detector group -> results, in priority order (the same selection the online path uses)."""
        detector_of = {(p.id, r.id): r.detector or r.id for p in packs for r in p.rules}
        candidates = sorted(
            (r for r in results if r.status in (RuleStatus.failed, RuleStatus.needs_review) and r.evidence),
            key=lambda r: (r.status != RuleStatus.failed, SEV_RANK[r.severity.value]),
        )
        groups: dict[str, list[RuleResult]] = {}
        for r in candidates:
            key = detector_of.get((r.pack_id, r.rule_id), r.rule_id)
            if key in groups or len(groups) < max_explanations:
                groups.setdefault(key, []).append(r)
        return groups

    def explain(self, result: RuleResult, framework: str, root: Path) -> AIEnrichment | None:
        resp = self._send(self.explain_prompt(result, framework, root), FindingExplanation, task="explain")
        if not isinstance(resp, FindingExplanation):
            return None
        return AIEnrichment(
            explanation=redact(resp.explanation),
            suggested_fix=redact(resp.suggested_fix) or None,
            suggested_diff=None if result.fix_diff else (redact(resp.suggested_diff) if resp.suggested_diff else None),
            model=getattr(self.transport, "model", None),
        )

    def enrich(self, results: list[RuleResult], packs: list[Pack], facts: CodeFacts, root: Path,
               max_explanations: int = 8) -> list[AIClassificationNote]:
        names = {p.id: p.short_name for p in packs}
        detector_of = {(p.id, r.id): r.detector or r.id for p in packs for r in p.rules}
        notes = self.classify(facts, root)
        candidates = sorted(
            (r for r in results if r.status in (RuleStatus.failed, RuleStatus.needs_review) and r.evidence),
            key=lambda r: (r.status != RuleStatus.failed, SEV_RANK[r.severity.value]),
        )
        done: dict[str, AIEnrichment | None] = {}
        for r in candidates:
            key = detector_of.get((r.pack_id, r.rule_id), r.rule_id)
            if key not in done:
                if len(done) >= max_explanations:
                    continue
                done[key] = self.explain(r, names.get(r.pack_id, r.pack_id), root)
            if done[key] is not None:
                r.ai = done[key]
        return notes


def gateway_from_settings(settings: Settings | None = None) -> AIGateway | None:
    from privtrace.ai.client import RoutedTransport
    from privtrace.ai.router import ai_available

    s = settings or get_settings()
    if not ai_available(s):
        return None
    try:
        transport = RoutedTransport()
    except Exception as e:  # SDK missing / bad config
        log.warning("Gemini unavailable (%s); scanning without AI", type(e).__name__)
        return None
    return AIGateway(transport, max_lines=s.max_snippet_lines)
