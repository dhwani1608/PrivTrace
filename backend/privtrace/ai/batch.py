"""Gemini Batch API for scheduled / non-interactive scans (batch prices: half of standard for the
models in config/pricing.yaml). The scan itself runs normally without AI; explanations are then
requested as one batch job and attached when it completes.

Same guarantees as the online path: every prompt goes through `AIGateway.guard` (redaction),
responses are validated against the Pydantic schema, and AI output can never change a status.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from privtrace.ai.client import usage_from
from privtrace.ai.gateway import AIGateway
from privtrace.ai.pricing import cost_of
from privtrace.ai.prompts import SYSTEM
from privtrace.ai.router import load_router
from privtrace.ai.schemas import FindingExplanation
from privtrace.models.results import ScanResult
from privtrace.packs.schema import Pack

log = logging.getLogger("privtrace.ai.batch")
DONE = {"JOB_STATE_SUCCEEDED", "JOB_STATE_FAILED", "JOB_STATE_CANCELLED", "JOB_STATE_EXPIRED"}


def _state(job: Any) -> str:
    st = getattr(job, "state", "")
    return str(getattr(st, "name", st))


def batch_enrich(result: ScanResult, packs: list[Pack], root: Path, client: Any, *, gateway: AIGateway,
                 poll_s: float = 30.0, timeout_s: float = 24 * 3600, sleep: Callable[[float], None] = time.sleep) -> int:
    """Submit one batch job for the scan's explanations, wait, attach. Returns explanations attached."""
    from google.genai import types

    rt = load_router().resolve("explain")
    names = {p.id: p.short_name for p in packs}
    groups = gateway.explain_targets(result.results, packs)
    keys = list(groups)
    if not keys:
        return 0
    requests = []
    for key in keys:
        r0 = groups[key][0]
        prompt = gateway.guard(gateway.explain_prompt(r0, names.get(r0.pack_id, r0.pack_id), root))
        requests.append(types.InlinedRequest(
            contents=prompt,
            config=types.GenerateContentConfig(system_instruction=SYSTEM, response_mime_type="application/json",
                                               response_schema=FindingExplanation, temperature=rt.config.temperature,
                                               max_output_tokens=rt.config.max_output_tokens)))
    job = client.batches.create(model=rt.model, src=requests, config={"display_name": f"privtrace-{result.scan_id}"})
    job_id = str(job.name)  # batch job resource id, e.g. "batches/123"
    waited = 0.0
    while _state(job) not in DONE:
        if waited >= timeout_s:
            # privtrace-ignore: DPDP-SEC-02,SECB-LOG-01,LLM02-PII-02 reason="job_id is the Batch API resource id (job.name), not a person's name"
            log.warning("batch %s not done after %.0fs", job_id, waited)
            return 0
        sleep(poll_s)
        waited += poll_s
        job = client.batches.get(name=job_id)
    if _state(job) != "JOB_STATE_SUCCEEDED":
        # privtrace-ignore: DPDP-SEC-02,SECB-LOG-01,LLM02-PII-02 reason="job_id is the Batch API resource id (job.name), not a person's name"
        log.warning("batch %s ended in %s", job_id, _state(job))
        return 0
    attached = 0
    responses = list(getattr(job.dest, "inlined_responses", None) or [])
    for key, item in zip(keys, responses, strict=False):
        resp = getattr(item, "response", None)
        if resp is None:
            continue
        u = usage_from(resp)
        c = cost_of(rt.model, u["input_tokens"], u["output_tokens"], u["cached_tokens"], batch=True, backend=rt.backend)
        result.ai_usage.append({"task": "explain", "model": rt.model, "backend": rt.backend, "location": rt.location,
                                "latency_ms": 0, "batch": True, **u, "cost_usd": c.usd, "estimate": c.estimate})
        try:
            parsed = FindingExplanation.model_validate_json(resp.text or "")
        except ValueError:
            continue
        before = [(r.rule_id, r.status) for r in result.results]
        for r in groups[key]:
            r.ai = gateway.enrichment(r, parsed, rt.model)
        assert [(r.rule_id, r.status) for r in result.results] == before  # AI never changes a status
        attached += 1
    if attached:
        result.ai_used, result.ai_model = True, rt.model
    return attached
