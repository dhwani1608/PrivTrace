"""Autopilot: find -> fix -> prove.

For each target (a failed rule, grouped with other failed rules that share its detector):
1. try the deterministic fix template, then the Gemini agent (up to `max_attempts` in total);
2. accept a patch only if it compiles, the existing tests pass, and a deterministic re-scan shows
   every rule in the group `passed` with no new findings elsewhere;
3. otherwise roll the sandbox back and report why.

Nothing here can change a rule result: acceptance is decided by `run_scan`, the same deterministic
pipeline as every scan.
"""

from __future__ import annotations

import ast
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from privtrace import DISCLAIMER
from privtrace.autopilot.agent import AgentModel, run_agent
from privtrace.autopilot.sandbox import Sandbox
from privtrace.core.redaction import redact
from privtrace.models.enums import CheckType, ManualAnswerValue, RuleStatus
from privtrace.models.results import RuleResult, ScanResult
from privtrace.packs.loader import load_packs, resolve_pack_ids
from privtrace.report.fixes import build_fix
from privtrace.scan import run_scan
from privtrace.scanner.facts import CodeFacts

log = logging.getLogger("privtrace.autopilot")

HELPERS = {
    "redact_pii": '''

def redact_pii(value):
    """Mask identifiers before data leaves the process (added by PrivTrace Autopilot; review and extend)."""
    import re

    text = str(value)
    text = re.sub(r"[\\w.+-]+@[\\w-]+\\.[\\w.]+", "[EMAIL]", text)
    text = re.sub(r"(?<!\\d)(?:\\+?91[\\s-]?)?[6-9]\\d{4}[\\s-]?\\d{5}(?!\\d)", "[PHONE]", text)
    text = re.sub(r"(?<!\\d)\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}(?!\\d)", "[AADHAAR]", text)
    text = re.sub(r"\\b[A-Z]{5}\\d{4}[A-Z]\\b", "[PAN]", text)
    return text
''',
    "hash_password": '''

def hash_password(password):
    """Salted scrypt hash (added by PrivTrace Autopilot). Verify with hashlib.scrypt and the stored salt."""
    import hashlib
    import os

    salt = os.urandom(16)
    digest = hashlib.scrypt(str(password).encode(), salt=salt, n=2**14, r=8, p=1)
    return "scrypt$" + salt.hex() + "$" + digest.hex()
''',
}


class TargetResult(BaseModel):
    detector: str
    rule_ids: list[str]
    title: str
    severity: str
    references: list[str]
    status: str = "pending"  # fixed | gave_up
    strategy: str | None = None  # template | agent
    attempts: int = 0
    reason: str = ""
    explanation: str = ""
    files: list[str] = Field(default_factory=list)


class AutopilotReport(BaseModel):
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target: str
    packs: list[str]
    before_score: float | None = None
    after_score: float | None = None
    targets: list[TargetResult] = Field(default_factory=list)
    diff: str = ""  # real code: written to the patch file / PR only, never sent to Gemini or stored unredacted
    changed_files: list[str] = Field(default_factory=list)
    test_command: str = ""
    tests_before_ok: bool | None = None
    model: str | None = None
    usage: list[dict] = Field(default_factory=list)
    disclaimer: str = DISCLAIMER
    # new file contents for the PR (real code): never serialised
    file_contents: dict[str, str] = Field(default_factory=dict, exclude=True)

    @property
    def fixed(self) -> list[TargetResult]:
        return [t for t in self.targets if t.status == "fixed"]

    def redacted(self) -> AutopilotReport:
        return self.model_copy(update={"diff": redact(self.diff)})


ModelFactory = Callable[[], AgentModel | None]


def _priced(u: dict) -> dict:
    from privtrace.ai.pricing import cost_of
    from privtrace.ai.router import load_router

    c = cost_of(str(u.get("model")), int(u.get("input_tokens", 0)), int(u.get("output_tokens", 0)),
                int(u.get("cached_tokens", 0)), backend=load_router().active_backend)
    return {**u, "cost_usd": c.usd, "estimate": c.estimate}


def pick_targets(result: ScanResult, packs, top: int, rule_ids: list[str] | None = None) -> list[tuple[str, list[RuleResult]]]:
    detector_of = {(p.id, r.id): r.detector for p in packs for r in p.rules}
    groups: dict[str, list[RuleResult]] = {}
    for r in result.results:
        if r.status != RuleStatus.failed or r.check_type == CheckType.manual or not r.evidence:
            continue
        if rule_ids and r.rule_id not in rule_ids:
            continue
        det = detector_of.get((r.pack_id, r.rule_id))
        if det:
            groups.setdefault(det, []).append(r)
    ranked = sorted(groups.items(), key=lambda kv: (-max(r.severity.rank for r in kv[1]), -len(kv[1]), kv[0]))
    return ranked[:top]


def _add_helpers(sandbox: Sandbox, files: list[str], notes: set[str]) -> None:
    for rel in files:
        if not rel.endswith(".py"):
            continue
        p = sandbox.root / rel
        text = p.read_text(encoding="utf-8")
        needed = [n for n in sorted(notes) if n in HELPERS and f"{n}(" in text and f"def {n}(" not in text
                  and f"import {n}" not in text and f" {n}," not in text]
        if not needed:
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        last_import = max((n.end_lineno or n.lineno for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))), default=0)
        lines = text.splitlines(keepends=True)
        block = "".join(HELPERS[n] for n in needed) + "\n"
        sandbox.write(rel, "".join(lines[:last_import]) + block + "".join(lines[last_import:]))


def _template_fix(sandbox: Sandbox, detector: str, rules: list[RuleResult], facts: CodeFacts) -> list[str]:
    evidence = [e for r in rules for e in r.evidence]
    files, notes = build_fix(detector, evidence, facts, sandbox.root)
    for rel, sf in files.items():
        sandbox.write(rel, sf.new_text())
    _add_helpers(sandbox, list(files), notes)
    return list(files)


def _task_prompt(rules: list[RuleResult], hints: list[str], feedback: str) -> str:
    r0 = rules[0]
    locs = "\n".join(f"- {e.file}:{e.line}  {e.detail}  | {e.snippet}" for r in rules for e in r.evidence[:8])
    parts = [
        f"Fix this finding: {r0.title} ({', '.join(r.rule_id for r in rules)}).",
        f"Why it matters: {r0.why_it_matters}",
        f"Expected fix: {r0.remediation}",
        "Locations (identifiers redacted):\n" + locs,
    ]
    if hints:
        parts.append("Guidance:\n" + "\n".join(f"- {h}" for h in hints))
    if r0.fix_diff:
        parts.append("A template diff that may help (redacted; adapt it, don't copy placeholders):\n" + r0.fix_diff[:3000])
    if feedback:
        parts.append(f"Your previous attempt was rejected: {feedback}. Try a different, smaller change.")
    parts.append("Done means: a deterministic re-scan no longer reports this finding, nothing new is reported, and tests pass.")
    return "\n\n".join(parts)


def accept(before: ScanResult, after: ScanResult, rule_ids: list[str]) -> tuple[bool, str]:
    status = {r.rule_id: r.status for r in after.results}
    still = [rid for rid in rule_ids if status.get(rid) != RuleStatus.passed]
    if still:
        return False, f"rule(s) still not passing after the patch: {', '.join(f'{r} ({status.get(r)})' for r in still)}"
    old = {f.fingerprint for f in before.findings}
    new = [f for f in after.findings if f.fingerprint not in old and f.rule_id not in rule_ids
           and f.status in (RuleStatus.failed, RuleStatus.needs_review)]
    if new:
        return False, "the patch introduced new finding(s): " + ", ".join(sorted({f"{f.rule_id} at {f.location}" for f in new}))[:300]
    return True, "rule passes on re-scan; no new findings"


def run_autopilot(
    root: Path,
    pack_ids: list[str],
    *,
    top: int = 3,
    rule_ids: list[str] | None = None,
    answers: dict[str, ManualAnswerValue] | None = None,
    model_factory: ModelFactory | None = None,
    max_attempts: int = 3,
    max_steps: int = 12,
    packs_dir: Path | None = None,
    label: str | None = None,
    test_command: list[str] | None = None,
    on_stage: Callable[[str], None] | None = None,
    use_templates: bool = True,
) -> AutopilotReport:
    stage = on_stage or (lambda _s: None)
    all_packs = load_packs(packs_dir)
    ids = resolve_pack_ids(pack_ids, all_packs)
    packs = [all_packs[i] for i in ids]
    hints = {r.id: r.fix_prompt_hints for p in packs for r in p.rules}

    with Sandbox(root, test_command=test_command) as sb:
        stage("scanning")
        before, facts = run_scan(sb.root, ids, answers, target_label=label or root.name, packs_dir=packs_dir, prompts=False)
        report = AutopilotReport(target=label or root.name, packs=ids, before_score=before.overall_score,
                                 test_command=" ".join(sb.test_command or []))
        baseline_tests = sb.run_tests()
        report.tests_before_ok = None if baseline_tests.skipped else baseline_tests.ok
        model = model_factory() if model_factory else None
        report.model = getattr(model, "model", None)
        current, cur_facts = before, facts

        for det, rules in pick_targets(before, packs, top, rule_ids):
            rids = [r.rule_id for r in rules]
            tr = TargetResult(detector=det, rule_ids=rids, title=rules[0].title, severity=max((r.severity for r in rules), key=lambda s: s.rank).value,
                              references=sorted({r.reference for r in rules}))
            report.targets.append(tr)
            stage(f"fixing {rids[0]}")
            # Earlier patches shift line numbers: work from the latest re-scan, not the first scan.
            latest = [r for r in current.results if r.rule_id in rids and r.status == RuleStatus.failed]
            if not latest:
                tr.status, tr.strategy, tr.reason = "fixed", "earlier change", "already passing after an earlier Autopilot change"
                continue
            rules = latest
            feedback = ""
            strategies = (["template"] if use_templates else []) + ["agent"] * max_attempts
            for strategy in strategies:
                if tr.attempts >= max_attempts:
                    break
                if strategy == "agent" and model is None:
                    if not tr.reason:
                        tr.reason = "no fix template applies and AI is not available"
                    break
                snap = sb.snapshot()
                if strategy == "template":
                    files = _template_fix(sb, det, rules, cur_facts)
                    if not files:
                        continue  # no template for this detector: not an attempt
                    tr.attempts += 1
                    explanation = "Applied PrivTrace's deterministic fix template for this rule."
                else:
                    tr.attempts += 1
                    out = run_agent(model, sb, _task_prompt(rules, [h for rid in rids for h in hints.get(rid, [])], feedback), max_steps=max_steps)  # type: ignore[arg-type]
                    report.usage += [_priced({**u, "task": "autopilot", "model": report.model}) for u in out.usage]
                    if out.error or not out.patches:
                        sb.restore(snap)
                        feedback = tr.reason = out.error or "the agent made no change"
                        continue
                    explanation = out.explanation
                ok, why = sb.compiles()
                if ok:
                    t = sb.run_tests()
                    if not t.skipped and not t.ok and baseline_tests.ok:
                        ok, why = False, "tests failed after the patch:\n" + t.output_tail[-800:]
                if ok:
                    after, after_facts = run_scan(sb.root, ids, answers, target_label=label or root.name, packs_dir=packs_dir, prompts=False)
                    ok, why = accept(current, after, rids)
                if ok:
                    tr.status, tr.strategy, tr.reason = "fixed", strategy, why
                    tr.explanation = redact(explanation)
                    tr.files = sorted(set(sb.changed_files()) - set().union(*[set(t2.files) for t2 in report.targets if t2 is not tr]))
                    current, cur_facts = after, after_facts
                    break
                sb.restore(snap)
                feedback = tr.reason = why
            if tr.status != "fixed":
                tr.status = "gave_up"

        report.after_score = current.overall_score
        report.diff = sb.diff()
        report.changed_files = sorted(sb.changed_files())
        report.file_contents = sb.changed_files()
    return report
