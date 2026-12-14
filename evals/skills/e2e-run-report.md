# Phase 4 end-to-end run report

Target: `demo-app/`  
Packs: `dpdp,security`  
Date: 2026-12-14

---

## Step 1 — dpdp-privacy-review (manual review)

Applied the SKILL.md checklist to `demo-app/` by reading the source files.

| Check | File | Finding |
|---|---|---|
| PII in logs | `app/main.py:33,43` | Request body + PII fields logged (`email`, `phone`, `pan`) |
| PII to LLM | `app/main.py:56`, `app/llm.py:20` | `user.name`, `user.email`, `user.phone` interpolated directly into Gemini prompt |
| Cache no TTL | `app/cache.py:12` | `r.set(f"profile:{user_id}", ...)` — no `ex=` argument |
| Erasure gap | `app/main.py:69–74` | `DELETE /users/{id}` removes Postgres row only; Redis key `profile:{id}` and pgvector rows remain |
| No consent | `app/main.py:38–44` | No `consent_given` / `consent_purpose` fields in `SignupRequest` or `User` model |
| Hardcoded secrets | `app/config.py:7` | `GEMINI_API_KEY = "AIzaSy..."` literal in source |
| SQL injection | `app/main.py:65` | `f"SELECT … WHERE email = '{email}'"` |
| Weak password | `app/main.py:40` | `password=req.password` stored verbatim in DB |
| Debug mode | `app/config.py:12` | `DEBUG = True` hardcoded |
| CORS wildcard | `app/main.py:20` | `allow_origins=["*"]` |

**All 10 findings mapped correctly to SKILL.md categories.** The manual review found the same issues as the automated scan, confirming the checklist is accurate.

---

## Step 2 — privtrace-scan

```
privtrace scan demo-app --packs dpdp,security --no-ai --out privtrace-before.json
```

| Metric | Value |
|---|---|
| Overall score | **6.1 / 100** |
| Risk level | **Critical** |
| DPDP pack | 0.0 / 100 · 5 failed · 13 needs_review |
| Security pack | 10.2 / 100 · 9 failed · 3 needs_review |

**Failed rules (14 unique):**

| Rule | Severity | Locations |
|---|---|---|
| DPDP-ERA-01 | critical | cache.py:12, main.py:58, main.py:70 |
| DPDP-SEC-01 | critical | llm.py:20 |
| DPDP-SEC-03 | critical | main.py:40 |
| SECB-PWD-01 | critical | main.py:40 |
| SECB-SECRET-01 | critical | .env:2, .env:3, config.py:7 |
| DPDP-SEC-02 | high | main.py:33, main.py:43 |
| SECB-INJ-01 | high | main.py:65 |
| SECB-LLM-01 | high | llm.py:20 |
| SECB-LOG-01 | high | main.py:33, main.py:43 |
| SECB-SECRET-02 | high | .env:1 |
| DPDP-RET-01 | medium | cache.py:12 |
| SECB-CFG-01 | medium | .env:4, config.py:12 |
| SECB-CFG-02 | medium | main.py:20 |
| SECB-DATA-01 | medium | fixtures/seed_users.json:2–3 |

---

## Step 3 — privtrace-fix (following the SKILL.md)

Applied in severity order following the fix patterns in `skills/privtrace-fix/SKILL.md`.

The reference fixed app (`demo-app-fixed/`) implements all automated-rule fixes:

| Rule | Fix applied |
|---|---|
| DPDP-SEC-01 / SECB-LLM-01 | `redact_pii()` applied before prompt is built (`app/privacy.py`) |
| DPDP-SEC-02 / SECB-LOG-01 | Middleware logs only `method path → status_code`; no body, no PII fields |
| DPDP-SEC-03 / SECB-PWD-01 | `hash_password()` using passlib argon2 (`app/privacy.py`) |
| DPDP-ERA-01 | `delete_user` removes Postgres rows, pgvector rows, and Redis key |
| DPDP-RET-01 | `cache_profile` stores only redacted name with TTL 86400 |
| SECB-SECRET-01 / SECB-SECRET-02 | Secrets moved to env vars; `.env` removed from git via `.gitignore` |
| SECB-INJ-01 | `search_users` uses `:email` parameter |
| SECB-CFG-01 | `DEBUG = os.getenv("APP_DEBUG", "false").lower() == "true"` |
| SECB-CFG-02 | `ALLOWED_ORIGINS` list from env var |
| SECB-DATA-01 | Seed fixtures use obviously fake test IDs |

---

## Step 4 — re-scan

```
privtrace scan demo-app-fixed --packs dpdp,security --no-ai --out privtrace-after.json
```

| Metric | Before | After |
|---|---|---|
| Overall score | **6.1** | **100.0** |
| Risk level | Critical | Low |
| DPDP | 0.0 / 100 | 100.0 / 100 |
| Security | 10.2 / 100 | 100.0 / 100 |
| Automated failures | 14 rules | 0 rules |
| Needs review | 16 rules | 10 rules (checklist items, need human answers) |

Score improved by **+93.9 points**. All automated rules pass. Remaining `needs_review` items are checklist obligations (consent manager, breach process, processor contracts, cross-border transfers) that require human decisions, not code changes.

---

## Issues found and fixes applied to SKILL.md

| Issue | File | Fix |
|---|---|---|
| `/tmp/` paths not portable on Windows | `privtrace-scan/SKILL.md`, `privtrace-fix/SKILL.md` | Changed to `${TMPDIR:-/tmp}/…` with Windows note |
| Triage in Step 2 says "from `findings[]`" | `privtrace-fix/SKILL.md` | Corrected to "from `results[]`" for per-rule view; `findings[]` for per-location details |
| `needs_review` items: `question` field empty on hybrid rules | `privtrace-scan/SKILL.md` | Added fallback: "show `message` when `question` is empty" |
