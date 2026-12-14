#!/usr/bin/env python3
"""Generate skills/dpdp-privacy-review/references/rules.md from pack YAMLs.

Usage:
    python scripts/gen_rules_reference.py
"""
from __future__ import annotations

import sys
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKS_DIR = REPO_ROOT / "packs"
OUT_FILE = REPO_ROOT / "skills" / "dpdp-privacy-review" / "references" / "rules.md"

# Packs to include, in display order
PACK_NAMES = [
    "dpdp-2023",
    "security-baseline",
]


def load_pack(name: str) -> dict:
    candidates = list(PACKS_DIR.glob(f"{name}*.yaml")) + list(PACKS_DIR.glob(f"{name}*.yml"))
    if not candidates:
        print(f"WARNING: no pack file found for '{name}' in {PACKS_DIR}", file=sys.stderr)
        return {}
    path = candidates[0]
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def severity_badge(s: str) -> str:
    return {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}.get(
        str(s).lower(), str(s).lower()
    )


def rule_type(rule: dict) -> str:
    t = rule.get("type") or rule.get("detection_type") or rule.get("check_type") or "automated"
    return str(t).lower()


def legal_ref(rule: dict) -> str:
    for key in ("legal_reference", "legal_ref", "reference", "references", "legislation"):
        v = rule.get(key)
        if v:
            return str(v) if not isinstance(v, list) else "; ".join(str(x) for x in v)
    return ""


def why(rule: dict) -> str:
    for key in ("why_it_matters", "rationale", "description", "summary"):
        v = rule.get(key)
        if v:
            return str(v).strip()
    return ""


def fix(rule: dict) -> str:
    for key in ("remediation", "fix", "suggested_fix", "recommendation"):
        v = rule.get(key)
        if v:
            return str(v).strip()
    return ""


def hint(rule: dict) -> str:
    for key in ("hint", "example", "code_hint"):
        v = rule.get(key)
        if v:
            return str(v).strip()
    return ""


def effective(rule: dict) -> str:
    v = rule.get("effective_date") or rule.get("effective") or ""
    return str(v) if v else ""


def build_md(packs: list[tuple[str, dict]]) -> str:
    lines: list[str] = []
    lines.append("# PrivTrace rules reference — DPDP 2023 + Security baseline")
    lines.append("")
    lines.append("> Generated from `packs/dpdp-2023.yaml` and `packs/security-baseline.yaml`.")
    lines.append("> Regenerate with: `python scripts/gen_rules_reference.py`")
    lines.append(">")
    lines.append("> References are engineering summaries. All findings are engineering evidence,")
    lines.append("> not legal advice. Citations are marked `[unverified]` until checked against")
    lines.append("> the official gazette text.")
    lines.append("")
    lines.append("---")
    lines.append("")

    for pack_name, pack in packs:
        meta = pack.get("metadata", pack)
        title = meta.get("name") or meta.get("title") or pack_name
        jurisdiction = meta.get("jurisdiction", "")
        status = meta.get("status", "")
        effective_date = meta.get("effective_date", "")
        source_url = meta.get("source_url") or meta.get("source") or ""

        lines.append(f"## {title}")
        lines.append("")
        parts = []
        if jurisdiction:
            parts.append(f"Jurisdiction: {jurisdiction}")
        if status:
            parts.append(f"Status: {status}")
        if effective_date:
            parts.append(f"Effective: {effective_date}")
        if parts:
            lines.append(" · ".join(parts))
        if source_url:
            lines.append(f"Source: {source_url}")
        lines.append("")

        rules = pack.get("rules", [])
        if not rules:
            lines.append("_(no rules found in pack)_")
            lines.append("")
            continue

        # Summary table
        lines.append("| Rule ID | Severity | Type | Title |")
        lines.append("|---|---|---|---|")
        for rule in rules:
            rid = rule.get("id", "")
            sev = severity_badge(rule.get("severity", ""))
            rtype = rule_type(rule)
            rtitle = rule.get("title") or rule.get("name") or rid
            lines.append(f"| {rid} | {sev} | {rtype} | {rtitle} |")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Detail sections
        for rule in rules:
            rid = rule.get("id", "")
            rtitle = rule.get("title") or rule.get("name") or rid
            sev = severity_badge(rule.get("severity", ""))
            rtype = rule_type(rule)
            ref = legal_ref(rule)
            eff = effective(rule)
            w = why(rule)
            f = fix(rule)
            h = hint(rule)

            meta_parts = [f"**Severity:** {sev}", f"**Type:** {rtype}"]
            if ref:
                meta_parts.append(f"**Reference:** {ref} [unverified]")
            if eff:
                meta_parts.append(f"**Effective:** {eff}")

            lines.append(f"### {rid} — {rtitle}")
            lines.append(" · ".join(meta_parts))
            lines.append("")
            if w:
                lines.append(f"**Why it matters:** {w}")
                lines.append("")
            if f:
                lines.append(f"**Fix:** {f}")
                lines.append("")
            if h:
                lines.append(f"**Hint:** {h}")
                lines.append("")
            lines.append("---")
            lines.append("")

    return "\n".join(lines)


def main() -> None:
    packs: list[tuple[str, dict]] = []
    for name in PACK_NAMES:
        data = load_pack(name)
        if data:
            packs.append((name, data))

    if not packs:
        print("ERROR: no packs loaded — check that packs/ exists in the repo root.", file=sys.stderr)
        sys.exit(1)

    md = build_md(packs)
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(md, encoding="utf-8")
    print(f"Written {OUT_FILE} ({len(md)} chars, {md.count(chr(10))} lines)")


if __name__ == "__main__":
    main()
