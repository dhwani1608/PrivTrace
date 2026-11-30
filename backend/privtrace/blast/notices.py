"""Breach notice drafts under DPDP s.8(6) + DPDP Rules 2025, Rule 7.

Two drafts: (a) intimation to the Data Protection Board, (b) notice to affected Data Principals, in
English, Hindi and Gujarati. The English draft is a deterministic template. Hindi and Gujarati are
drafted by Gemini (structured output) from the English draft and the blast-radius facts, which
contain only data CATEGORIES and field names, never values. Everything is labelled
"DRAFT — legal review required".

Required contents follow the official PIB summary of Rule 7 (plain language; what happened; likely
impact; steps taken; what the person can do; contact). The 72-hour detailed report to the Board and
its exact contents are from secondary sources and are marked "verify against Rule 7".
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from privtrace.blast.radius import BlastReport

LABEL = "DRAFT — legal review required"
Lang = Literal["en", "hi", "gu"]
LANG_NAMES = {"en": "English", "hi": "Hindi (हिन्दी)", "gu": "Gujarati (ગુજરાતી)"}
SOURCE = "https://static.pib.gov.in/WriteReadData/specificdocs/documents/2025/nov/doc20251117695301.pdf"


class NoticeDraft(BaseModel):
    """Gemini response schema for one translated notice."""

    subject: str
    body: str


class Notice(BaseModel):
    audience: Literal["board", "data_principals"]
    language: Lang
    subject: str
    body: str
    placeholders: list[str] = Field(default_factory=list)
    generated_by: str = "template"
    label: str = LABEL


class NoticeSet(BaseModel):
    store: str
    reference: str = "DPDP Act 2023, s.8(6); DPDP Rules 2025, Rule 7"
    source_url: str = SOURCE
    notices: list[Notice]
    notes: list[str] = Field(default_factory=list)
    label: str = LABEL


PLACEHOLDERS = ["[ORGANISATION NAME]", "[DATE AND TIME BREACH WAS DETECTED]", "[DATE/PERIOD OF THE BREACH]",
                "[NUMBER OF PEOPLE AFFECTED]", "[CONTACT NAME / DPO]", "[CONTACT EMAIL AND PHONE]", "[MEASURES TAKEN]"]


def _categories_text(b: BlastReport) -> str:
    human = {"government_id": "government ID numbers (e.g. PAN/Aadhaar)", "financial": "financial details",
             "health": "health information", "biometric": "biometric data", "credentials": "account credentials",
             "children": "information about children", "contact": "contact details (email/phone)",
             "identity": "names and profile details", "location": "location data", "request_body": "form submissions"}
    return ", ".join(human.get(c, c.replace("_", " ")) for c in b.categories) or "personal data"


def english(b: BlastReport) -> list[Notice]:
    cats = _categories_text(b)
    principal = Notice(audience="data_principals", language="en", placeholders=PLACEHOLDERS,
                       subject="[ORGANISATION NAME]: important notice about your personal data",
                       body=f"""{LABEL}

Dear user,

What happened: On [DATE/PERIOD OF THE BREACH] we found that some of your personal data held in our {b.store} system may have been accessed without authorisation. We detected this on [DATE AND TIME BREACH WAS DETECTED].

What data was involved: {cats}. Passwords, if any, were [stored hashed / not involved; confirm].

What this could mean for you: someone could use this information to contact you pretending to be us, attempt fraud, or try to access your accounts{' and use your identity documents' if 'government_id' in b.categories else ''}.

What we have done: [MEASURES TAKEN]: for example we closed the access, rotated keys, and are reviewing every system that held this data.

What you can do: be careful with calls, emails or messages that ask for OTPs, passwords or payments; change your password if you reused it elsewhere; watch your bank and card statements.

Contact: [CONTACT NAME / DPO], [CONTACT EMAIL AND PHONE]. You can also complain to the Data Protection Board of India.

[ORGANISATION NAME]""")
    board = Notice(audience="board", language="en", placeholders=PLACEHOLDERS,
                   subject="Intimation of personal data breach under section 8(6), DPDP Act 2023: [ORGANISATION NAME]",
                   body=f"""{LABEL}

To: Data Protection Board of India (through its digital portal)

1. Data Fiduciary: [ORGANISATION NAME]; contact person: [CONTACT NAME / DPO], [CONTACT EMAIL AND PHONE].
2. Description of the breach: unauthorised access to/disclosure from the {b.store} store ({b.kind.replace('_', ' ')}{', a third-party processor' if b.third_party else ''}).
3. Nature and extent: categories of personal data: {cats}; approximate number of Data Principals: [NUMBER OF PEOPLE AFFECTED].
4. Timing and location: occurred [DATE/PERIOD OF THE BREACH]; detected [DATE AND TIME BREACH WAS DETECTED]; systems: {', '.join(w.code for w in b.writers[:5]) or b.store}.
5. Likely impact on Data Principals: {'high, because sensitive categories are involved' if any(f.sensitive for f in b.fields) else 'moderate'}: phishing, fraud, impersonation.
6. Measures taken and proposed to mitigate the risk: [MEASURES TAKEN].
7. Intimation to affected Data Principals: [DATE SENT / CHANNEL].

A detailed report with updated facts, circumstances and reasons, mitigation, findings about the cause and remedial measures will follow within the period prescribed by Rule 7 (secondary sources state 72 hours; verify against Rule 7).

Maximum statutory penalty exposure noted for internal assessment only (not part of this intimation).""")
    return [board, principal]


def translate(notices: list[Notice], lang: Lang, ai: Any) -> list[Notice]:
    """Gemini drafts the translation; placeholders and the DRAFT label must survive."""
    out = []
    for n in notices:
        prompt = (f"Translate this {n.audience.replace('_', ' ')} notice into {LANG_NAMES[lang]} in plain, respectful language "
                  f"that an ordinary person understands. Keep every text in square brackets EXACTLY as written (do not translate "
                  f"placeholders). Keep the first line '{LABEL}' in English. Do not add facts.\n\nSUBJECT: {n.subject}\n\nBODY:\n{n.body}")
        resp = ai._send(prompt, NoticeDraft, task="drafting")
        if isinstance(resp, NoticeDraft) and LABEL in resp.body and all(p in resp.body + resp.subject for p in ("[ORGANISATION NAME]",)):
            out.append(n.model_copy(update={"language": lang, "subject": resp.subject, "body": resp.body,
                                            "generated_by": str((ai.usage[-1] if getattr(ai, "usage", None) else {}).get("model")
                                                                or getattr(ai.transport, "model", "gemini"))}))
    return out


def breach_notices(b: BlastReport, languages: list[Lang], ai: Any = None) -> NoticeSet:
    en = english(b)
    ns = NoticeSet(store=b.store, notices=list(en) if "en" in languages else [])
    for lang in [x for x in languages if x != "en"]:
        if ai is None:
            ns.notes.append(f"{LANG_NAMES[lang]} draft needs Gemini (AI is off on this server) or a human translator.")
            continue
        tr = translate(en, lang, ai)
        if len(tr) < len(en):
            ns.notes.append(f"{LANG_NAMES[lang]} draft could not be generated reliably; use a human translator.")
        ns.notices += tr
    return ns
