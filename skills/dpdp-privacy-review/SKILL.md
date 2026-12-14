---
name: dpdp-privacy-review
description: >
  Reviews code or a git diff for personal-data risks under India's DPDP Act 2023 / DPDP Rules 2025 and a security baseline — no install needed, works on any file or paste. Use this skill whenever someone says "review this code for privacy", "check for DPDP compliance", "is this safe to ship", "does this log personal data", "PII in logs", "consent check", "data protection review", "review this diff for privacy issues", "check my FastAPI / Django / Node route for personal data leaks", or pastes code and asks if it's compliant. Also triggers for "DPDP", "data fiduciary", "personal data", "user data safety", "privacy audit", "GDPR-style review", or any mention of Aadhaar, PAN, phone numbers, or health data in code context. Produces findings with file:line references, severity, the legal clause it triggers, and a concrete fix. Ends by offering a full automated scan with privtrace-scan for wider coverage.
---

# DPDP Privacy Review

> **Scope reminder:** These findings are engineering evidence from code analysis. They are **not legal advice** and are not a legal determination of compliance or non-compliance. Have a qualified professional review your obligations under the DPDP Act.

## What you do

Review the code, diff, or file the user has shared for personal-data risks under India's **Digital Personal Data Protection Act 2023 + DPDP Rules 2025** and a security baseline. No tool installation needed — reason about the code directly.

---

## Review checklist

Work through each category below. For each one, look at the actual code, then report what you find.

### 1. PII in logs (`DPDP-SEC-02` / `SECB-LOG-01`) — HIGH
Scan for `log`, `logger`, `print`, `console.log`, `logging.*`, structured-log calls. Flag any that log:
- Request bodies (`request.json()`, `model_dump()`, `body`, `payload`, `data`)
- Personal fields: name, email, phone, `aadhaar`, `pan`, `dob`, `address`, IP when linked to identity
- Passwords, tokens, keys

**Fix pattern:** Log `user_id` / `request_id` instead. Add a redacting filter as a safety net.

### 2. PII sent to LLMs / third-party APIs (`DPDP-SEC-01` / `SECB-LLM-01`) — CRITICAL
Look for `openai`, `genai`, `anthropic`, `gemini`, `requests.post`, `httpx.post` and similar. Check whether personal fields flow into:
- Prompt strings (`f"...{user.name}..."`, f-string with PII fields)
- Request bodies to external APIs

**Fix pattern:** Redact before the prompt is built. Use a shared `redact_pii()` helper, not inline deletion.

### 3. Personal data stored in caches / vector stores without TTL (`DPDP-RET-01`) — MEDIUM
Look for `redis.set(`, `cache.set(`, `r.set(`, `setex` calls. If a PII-bearing value is set without `ex=` or `px=`, it lives forever.

**Fix pattern:** Add `ex=86400` (or appropriate TTL) to every Redis/cache write that holds personal data.

### 4. Erasure gaps (`DPDP-ERA-01`) — CRITICAL
Find the user-delete / account-deletion handler. Check which stores it clears. Cross-reference stores that *receive* personal data earlier in the codebase (DB, Redis, pgvector, files, logs).

**Fix pattern:** The delete path must touch every store: main DB rows, embeddings (pgvector/Chroma), cache keys `profile:{id}`, `session:{id}`, log purge if any.

### 5. Consent not captured (`DPDP-CON-01`) — HIGH
At sign-up / data-collection endpoints, look for consent fields: `consent_given`, `consent_purpose`, `consented_at`, `notice_version`. Missing = needs review.

### 6. Hardcoded secrets / identifiers (`SECB-SECRET-01` / `SECB-DATA-01`) — CRITICAL/MEDIUM
Scan for:
- API keys, tokens, passwords assigned as string literals
- Real-looking Aadhaar (12 digits), PAN (`[A-Z]{5}[0-9]{4}[A-Z]`), phone numbers in code/fixtures

**Fix pattern:** Move to env vars; replace real identifiers with obviously fake test values.

### 7. SQL injection (`SECB-INJ-01`) — HIGH
Look for `f"SELECT … {variable}"`, `% user_input`, `+ user_input` in SQL strings.

### 8. Weak passwords / security config (`DPDP-SEC-03` / `SECB-PWD-01`) — CRITICAL
- Passwords stored without bcrypt/argon2
- `DEBUG=True` / `debug=True` hardcoded
- `allow_origins=["*"]` (CORS wildcard)
- `verify=False` in HTTP calls

---

## Output format

For every finding:

```
[RULE-ID] SEVERITY — Title
  Location: file.py:line (or "line N" for a paste)
  What: one-sentence description of the problem
  Why: the DPDP / security clause it triggers and the concrete risk
  Fix: the smallest diff that resolves it
```

Group by severity: Critical → High → Medium → Low.

After findings, include a **summary table**:

| Rule | Status | Severity |
|---|---|---|
| DPDP-SEC-01 | failed | critical |
| DPDP-SEC-02 | needs review | high |
| SECB-SECRET-01 | passed | — |

Use only: `passed` / `failed` / `needs review`. Never say "compliant" or "non-compliant".

End with:

> For a full automated scan with file:line evidence across the whole repo, run **`privtrace scan . --packs dpdp,security`** (or use the `privtrace-scan` skill if installed).

---

## Rules reference

The full rule list (all 18 DPDP + 13 Security rules, with legal citations and fix hints) is in `references/rules.md`. Read it when you need the exact legal reference, the effective date of a rule, or additional remediation detail.

---

## Important limits

- This is a **static review** of what you can see. It does not follow cross-file data flows, does not run the code, and does not reach infrastructure.
- Checklist rules (consent, breach process, processor contracts) are always **needs review** — they require your answer, not code analysis.
- Results are engineering evidence. They are **not legal advice**.
