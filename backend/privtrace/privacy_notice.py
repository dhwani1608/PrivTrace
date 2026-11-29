"""DPDP privacy notice draft generated from what the code actually does (the data-flow map).

Sections follow DPDP Act s.5 + Rules 2025 (notice: the personal data and the purpose, how to withdraw
consent, how to complain to the Board). Facts come from the scan only: collected fields by category,
processors / third parties (LLM, HTTP, analytics sinks), retention signals (cache TTL, purge jobs),
withdrawal and grievance paths. Unknowns are explicit [PLACEHOLDERS]. Hindi and Gujarati are Gemini
translations of the English draft (placeholders preserved). Everything is "DRAFT — legal review required".

If the user pastes their current notice, categories collected in code but not mentioned in it are
flagged as mismatches.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from pydantic import BaseModel, Field

from privtrace.blast.notices import LABEL, LANG_NAMES, NoticeDraft
from privtrace.models.enums import RuleStatus
from privtrace.models.results import ScanResult

HUMAN = {"government_id": "Government identifiers (e.g. PAN, Aadhaar)", "financial": "Financial details (bank / card / UPI)",
         "health": "Health information", "biometric": "Biometric data", "credentials": "Account credentials (stored hashed)",
         "contact": "Contact details (email, phone)", "identity": "Name and profile details", "location": "Location",
         "demographic": "Age / date of birth / gender", "request_body": "Information you type into forms and chats",
         "model": "Account records"}
KEYWORDS = {"government_id": ["pan", "aadhaar", "government", "identity document", "id number"],
            "financial": ["bank", "card", "upi", "financial", "payment"], "health": ["health", "medical"],
            "biometric": ["biometric", "fingerprint", "face"], "credentials": ["password", "credential"],
            "contact": ["email", "phone", "mobile", "contact"], "identity": ["name", "profile"],
            "location": ["location", "address"], "demographic": ["age", "birth", "gender"],
            "request_body": ["messages", "chat", "form", "content you"]}
THIRD = {"llm": "AI model provider (prompts may include the text you send)", "http": "External service / API",
         "analytics": "Analytics provider", "vector_store": "Search / AI memory index"}


class PrivacyNotice(BaseModel):
    language: str
    title: str
    body: str
    generated_by: str = "template"


class NoticeResult(BaseModel):
    notices: list[PrivacyNotice]
    facts: dict[str, Any]
    mismatches: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    reference: str = "DPDP Act 2023, s.5 (notice) and s.6(4) (withdrawal); DPDP Rules 2025, Rule 3 (to verify)"
    label: str = LABEL


def facts_from(result: ScanResult) -> dict[str, Any]:
    g = result.data_flow or {}
    nodes = {n["id"]: n for n in g.get("nodes", [])}
    fields: dict[str, set[str]] = defaultdict(set)
    for n in nodes.values():
        if n["type"] == "source":
            fields[n.get("category") or "identity"].add(n["label"].split(" (")[0])
    sinks = [n for n in nodes.values() if n["type"] == "sink"]
    processors = sorted({f"{THIRD[s['category']]}: {s['label']}" for s in sinks if s.get("category") in THIRD})
    stores = sorted({s["label"] for s in sinks if s.get("category") in ("db_write", "cache", "file_write", "vector_store")})
    status = {r.rule_id: r.status for r in result.results}
    passed = lambda *ids: any(status.get(i) == RuleStatus.passed for i in ids)  # noqa: E731
    return {
        "categories": {c: sorted(v) for c, v in sorted(fields.items())},
        "processors": processors,
        "stores": stores,
        "retention_in_code": passed("DPDP-RET-02", "DPDP-RET-01"),
        "erasure_covers_all_stores": passed("DPDP-ERA-01"),
        "withdrawal_path": passed("DPDP-CON-02"),
        "grievance_answer": result.manual_answers.get("DPDP-GRV-01"),
        "cross_border": bool(processors),
    }


def english(result: ScanResult, f: dict[str, Any]) -> str:
    cats = "\n".join(f"- {HUMAN.get(c, c.replace('_', ' ').title())}" for c in f["categories"]) or "- [LIST THE DATA YOU COLLECT]"
    procs = "\n".join(f"- {p}" for p in f["processors"]) or "- None found in code. [CONFIRM]"
    retention = ("Some data is deleted automatically after a set period. [STATE THE PERIOD FOR EACH CATEGORY]"
                 if f["retention_in_code"] else "[STATE HOW LONG EACH CATEGORY IS KEPT AND WHEN IT IS ERASED]")
    erasure = "" if f["erasure_covers_all_stores"] else "\n[ENGINEERING NOTE, remove before publishing: the scan found stores the delete path does not reach. Fix before promising erasure.]"
    withdraw = ("You can withdraw consent at any time in [SETTINGS > PRIVACY], as easily as you gave it."
                if f["withdrawal_path"] else "You can withdraw consent at any time at [HOW TO WITHDRAW], as easily as you gave it.\n"
                "[ENGINEERING NOTE, remove before publishing: no withdraw-consent path was found in code (DPDP-CON-02).]")
    abroad = ("\nSome of these providers may process data outside India. [NAME THE COUNTRIES / CONFIRM]" if f["cross_border"] else "")
    return f"""{LABEL}

# Privacy notice: [ORGANISATION NAME]

We process your personal data under the Digital Personal Data Protection Act, 2023. This notice tells you what
we collect, why, who we share it with, and how to exercise your rights.

## What we collect
{cats}

## Why we use it
[PURPOSE FOR EACH CATEGORY, e.g. "email and phone: to create your account and send login codes"]

## Who we share it with
{procs}{abroad}

## How long we keep it
{retention}{erasure}

## Your rights
You can ask to access, correct, update or erase your data, and nominate someone to act for you. We respond within [TIMELINE].
{withdraw}

## Contact and complaints
[CONTACT NAME / DATA PROTECTION OFFICER], [EMAIL], [PHONE]. If you are not satisfied with our response, you can
complain to the Data Protection Board of India.

Last updated: [DATE]"""


def mismatches(f: dict[str, Any], existing: str) -> list[str]:
    text = existing.lower()
    out = []
    for cat in f["categories"]:
        if not any(k in text for k in KEYWORDS.get(cat, [cat])):
            out.append(f"Code collects {HUMAN.get(cat, cat)} ({', '.join(f['categories'][cat][:4])}) but your notice doesn't mention it.")
    for p in f["processors"]:
        kind = p.split(":")[0].lower()
        if ("ai" in kind and not re.search(r"\b(ai|artificial intelligence|model|llm|gemini|openai)\b", text)) or \
           ("analytics" in kind and "analytics" not in text):
            out.append(f"Code sends data to: {p}, but your notice doesn't say so.")
    if f["processors"] and not re.search(r"(outside india|abroad|other countries|cross-border|transfer)", text):
        out.append("Third parties may process data outside India; the notice doesn't mention transfers.")
    if "withdraw" not in text:
        out.append("The notice doesn't explain how to withdraw consent (DPDP s.6(4)).")
    if "board" not in text:
        out.append("The notice doesn't mention complaining to the Data Protection Board.")
    return out


def generate(result: ScanResult, languages: list[str], *, existing_notice: str | None = None, ai: Any = None) -> NoticeResult:
    f = facts_from(result)
    en = PrivacyNotice(language="en", title="Privacy notice (draft)", body=english(result, f))
    out = NoticeResult(notices=[en] if "en" in languages else [], facts=f,
                       mismatches=mismatches(f, existing_notice) if existing_notice else [])
    for lang in [x for x in languages if x in ("hi", "gu")]:
        if ai is None:
            out.notes.append(f"{LANG_NAMES[lang]} draft needs Gemini (AI is off) or a human translator.")
            continue
        prompt = (f"Translate this privacy notice into {LANG_NAMES[lang]} in plain language. Keep every [BRACKETED PLACEHOLDER] and the "
                  f"first line '{LABEL}' exactly as written; keep the Markdown headings; add nothing.\n\nSUBJECT: Privacy notice\n\nBODY:\n{en.body}")
        resp = ai._send(prompt, NoticeDraft, task="drafting")
        if isinstance(resp, NoticeDraft) and LABEL in resp.body and "[ORGANISATION NAME]" in resp.body:
            model = (ai.usage[-1] if getattr(ai, "usage", None) else {}).get("model", "gemini")
            out.notices.append(PrivacyNotice(language=lang, title=resp.subject, body=resp.body, generated_by=str(model)))
        else:
            out.notes.append(f"{LANG_NAMES[lang]} draft could not be generated reliably; use a human translator.")
    return out
