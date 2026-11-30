"""Ask PrivTrace: questions about one scan, answered by Gemini function calling over the stored result.

Tools (all read the redacted ScanResult; customer code is gone after the scan):
- get_flows(field): where a personal-data field goes (code paths, sinks, file:line)
- get_findings(rule=None, file=None): matching rule results with evidence
- get_store_contents_summary(store): fields/categories reaching a store (from the Blast Radius engine)
- get_redacted_snippet(file, lines): the redacted evidence lines stored for that file/range

Every answer must cite file:line and/or rule ids that came from tool results. If the tools return
nothing relevant, the answer says the scan doesn't show it. The model never sees code that wasn't
already redacted and stored in the report.
"""

from __future__ import annotations

import json
import re
from typing import Any

from privtrace.autopilot.agent import AgentModel, StepResult
from privtrace.core.redaction import contains_unredacted_pii, redact
from privtrace.models.results import ScanResult

SYSTEM = """You are Ask PrivTrace. Answer questions about ONE compliance scan of a codebase, using only the tools.
Rules: call tools before answering; cite every claim with a file:line or rule id from tool results, in square brackets,
e.g. [app/main.py:42] [DPDP-SEC-02]; if the tools don't show it, say "The scan doesn't show this." Never guess.
Be concise (≤ 8 sentences). This is engineering evidence, not legal advice; never say "compliant"."""

TOOLS: list[dict[str, Any]] = [
    {"name": "get_flows", "description": "Where a personal-data field (e.g. 'aadhaar', 'email', 'pan') flows: code paths and sinks with file:line.",
     "parameters": {"type": "object", "properties": {"field": {"type": "string"}}, "required": ["field"]}},
    {"name": "get_findings", "description": "Rule results filtered by rule id, file, status (failed|needs_review|passed), "
                                            "deadline (due_by YYYY-MM-DD: obligations that START between today and that date, i.e. what that deadline adds) and/or topic keyword "
                                            "(e.g. 'consent', 'erasure', 'logs', 'children'). One call usually answers a question.",
     "parameters": {"type": "object", "properties": {"rule": {"type": "string"}, "file": {"type": "string"},
                                                     "status": {"type": "string"}, "due_by": {"type": "string", "description": "YYYY-MM-DD"},
                                                     "topic": {"type": "string"}}}},
    {"name": "get_store_contents_summary", "description": "Which fields and data categories reach a store (db, log, llm, cache, vector store, third party).",
     "parameters": {"type": "object", "properties": {"store": {"type": "string"}}, "required": ["store"]}},
    {"name": "get_redacted_snippet", "description": "Redacted evidence lines recorded for a file (optionally a line range like '30-45').",
     "parameters": {"type": "object", "properties": {"file": {"type": "string"}, "lines": {"type": "string"}}, "required": ["file"]}},
]
_CITE = re.compile(r"\[([\w./-]+:\d+|[A-Z0-9]+(?:-[A-Z0-9]+)+)\]")


class ScanTools:
    def __init__(self, result: ScanResult):
        self.r = result
        self.cited: set[str] = set()

    def _cite(self, *items: str) -> None:
        self.cited.update(i for i in items if i)

    def get_flows(self, field: str) -> dict[str, Any]:
        g = self.r.data_flow or {}
        nodes = {n["id"]: n for n in g.get("nodes", [])}
        f = field.lower().strip()
        srcs = [n for n in nodes.values() if n["type"] == "source" and f in n["label"].lower()]
        out = []
        for s in srcs:
            for e in g.get("edges", []):
                if e["source"] != s["id"]:
                    continue
                for e2 in g.get("edges", []):
                    if e2["source"] == e["target"] and set(e2.get("locations", [])) & set(e.get("locations", [])):
                        locs = sorted(set(e2["locations"]) & set(e["locations"]))
                        self._cite(*locs)
                        out.append({"field": s["label"], "via": nodes[e["target"]]["label"], "to": nodes[e2["target"]]["label"],
                                    "risky": e2.get("risky", False), "redacted_on_path": e2.get("label") == "redacted", "at": locs})
        return {"field": field, "flows": out[:30]} if out else {"field": field, "flows": [], "note": "no flows of this field in the scan"}

    def get_findings(self, rule: str | None = None, file: str | None = None, status: str | None = None, due_by: str | None = None,
                     topic: str | None = None) -> dict[str, Any]:
        from privtrace.readiness import readiness

        due: set[str] | None = None
        if due_by:  # obligations that START after today and on/before due_by (i.e. what this deadline adds)
            rd = readiness(self.r)
            due = {x["rule_id"] for g in rd["groups"] if g["date"] != "undated" and rd["today"] < g["date"] <= due_by
                   for x in g["failed"] + g["needs_review"]}
        rows = []
        for r in self.r.results:
            if rule and r.rule_id.upper() != rule.strip().upper():
                continue
            if status and r.status.value != status:
                continue
            if file and not any(file in e.file for e in r.evidence):
                continue
            if due is not None and r.rule_id not in due:
                continue
            if topic and not any(topic.lower() in x.lower() for x in (r.title, r.message, r.why_it_matters, r.rule_id, *r.tags)):
                continue
            ev = [f"{e.file}:{e.line}" for e in r.evidence[:5] if e.file]
            self._cite(r.rule_id, *ev)
            rows.append({"rule_id": r.rule_id, "title": r.title, "status": r.status.value, "severity": r.severity.value,
                         "reference": r.reference, "message": redact(r.message)[:300], "evidence": ev})
        rows.sort(key=lambda x: (x["status"] != "failed", x["status"] != "needs_review"))
        return {"count": len(rows), "results": rows[:25]}

    def get_store_contents_summary(self, store: str) -> dict[str, Any]:
        from privtrace.blast.radius import list_stores, simulate

        s = store.lower()
        match = [x for x in list_stores(self.r) if s in x["label"].lower() or s in (x["kind"] or "")]
        if not match:
            return {"store": store, "note": "no such store in the scan", "stores": [x["label"] for x in list_stores(self.r)]}
        b = simulate(self.r, match[0]["id"])
        locs = [loc for w in b.writers for loc in w.locations]
        self._cite(*locs)
        return {"store": b.store, "fields": [f"{f.name} ({f.category})" for f in b.fields], "categories": b.categories,
                "written_at": locs, "exposure_score": b.exposure_score}

    def get_redacted_snippet(self, file: str, lines: str | None = None) -> dict[str, Any]:
        lo, hi = 0, 10**9
        if lines and re.match(r"^\d+(-\d+)?$", lines):
            a, _, b = lines.partition("-")
            lo, hi = int(a), int(b or a)
        seen: dict[int, str] = {}
        for r in self.r.results:
            for e in r.evidence:
                if file in e.file and lo <= e.line <= hi and e.snippet:
                    seen[e.line] = redact(e.snippet)
                    self._cite(f"{e.file}:{e.line}")
        if not seen:
            return {"file": file, "note": "no stored evidence lines for this file/range (code is deleted after the scan)"}
        return {"file": file, "lines": {str(k): v for k, v in sorted(seen.items())[:40]}}

    def call(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        fn = {"get_flows": self.get_flows, "get_findings": self.get_findings,
              "get_store_contents_summary": self.get_store_contents_summary,
              "get_redacted_snippet": self.get_redacted_snippet}.get(name)
        if fn is None:
            return {"error": f"unknown tool {name}"}
        try:
            out = fn(**{k: v for k, v in args.items() if v not in (None, "")})
        except TypeError as e:
            return {"error": f"bad arguments: {e}"}
        text = json.dumps(out)
        if contains_unredacted_pii(redact(text)):  # pragma: no cover - stored results are already redacted
            return {"error": "result withheld: contained identifiers"}
        return json.loads(redact(text))


def ask(result: ScanResult, question: str, model: AgentModel, *, max_steps: int = 6) -> dict[str, Any]:
    from privtrace.readiness import readiness

    tools = ScanTools(result)
    rd = readiness(result)
    context = (f"Context (from the scan): today is {rd['today']}; packs: {', '.join(result.packs)}; upcoming deadlines: "
               + ("; ".join(f"{d['label']} = {d['date']} ({d['failed_due']} failed finding(s) due then)" for d in rd["deadlines"])
                  or "none")
               + ". For a deadline question call get_findings(due_by=<that date>) once.")
    model.start(SYSTEM, context + "\n\nQuestion: " + redact(question.strip())[:1000])
    results: list[tuple[str, dict[str, Any]]] = []
    calls_made: list[str] = []
    usage: list[dict[str, Any]] = []
    answer = ""
    for i in range(max_steps):
        last = i == max_steps - 1
        finalize = getattr(model, "finalize", None)
        step: StepResult = finalize(results) if last and finalize else model.step(results)
        if step.usage:
            usage.append(step.usage)
        if not step.calls:
            answer = redact(step.text).strip()
            break
        results = []
        for c in step.calls:
            calls_made.append(c.name)
            results.append((c.name, tools.call(c.name, c.args)))
    else:
        answer = "I couldn't finish within the step limit. Try a narrower question."
    cites = sorted(set(_CITE.findall(answer)))
    grounded = [c for c in cites if c in tools.cited]
    ungrounded = [c for c in cites if c not in tools.cited]
    if not grounded and "doesn't show" not in answer.lower():
        answer += "\n\n(No citations from the scan support this answer: treat it as unverified. The scan may not show this.)"
    elif ungrounded:
        answer += f"\n\n(Removed unsupported citations: {', '.join(ungrounded)}.)"
        for c in ungrounded:
            answer = answer.replace(f"[{c}]", "")
    return {"answer": answer, "citations": grounded, "tools_used": calls_made, "usage": usage,
            "disclaimer": result.disclaimer}


class GeminiAssistantModel:
    """Function-calling chat with the 'assistant' task model (config/models.yaml)."""

    def __init__(self, credentials: Any = None):
        from privtrace.ai.router import load_router
        from privtrace.autopilot.agent import GeminiAgentModel

        rt = load_router().resolve("assistant")
        self._inner = GeminiAgentModel(rt.model, max_output_tokens=rt.config.max_output_tokens, temperature=rt.config.temperature,
                                       location=rt.location, credentials=credentials)
        self.model = rt.model
        from google.genai import types

        self._inner.config.tools = [types.Tool(function_declarations=[types.FunctionDeclaration(**t) for t in TOOLS])]

    def start(self, system: str, task: str) -> None:
        self._inner.start(system, task)

    def step(self, tool_results: list[tuple[str, dict[str, Any]]]) -> StepResult:
        return self._inner.step(tool_results)

    def finalize(self, tool_results: list[tuple[str, dict[str, Any]]]) -> StepResult:
        return self._inner.finalize(tool_results)


