# Feedback log: feedback → change → commit

How real feedback reaches the product. The source of truth is `config/feedback_log.yaml`; the
admin **Feedback** tab shows it next to live data.

## Where feedback comes from

| Channel | Where | Stored as |
|---|---|---|
| 👍 Useful / 👎 False positive / 🤷 Unclear on every finding, plus an optional comment | Report → finding detail | `feedback` table (comment redacted before storage) |
| "What should we build next?" | App footer | `suggestions` table (redacted) |
| Precision per rule = useful ÷ (useful + false positive) | Admin → Feedback | computed |
| Dogfooding + eval harness | CI self-scan, `privtrace eval` | entries below |
| Pilot calls / demos (to be added by DV) | — | entries below |

A rule whose precision drops below 70% is highlighted in red on the admin tab. The response is to
fix the detector, add a test fixture that reproduces the false positive, and add an entry here.

## Changes made

| Date | Source | Feedback | Change | Rules | Commit |
|---|---|---|---|---|---|
| 2026-11-29 | Dogfooding (demo-app Autopilot) | Password rule still failed after hashing with stdlib scrypt | scrypt/pbkdf2 recognised; template follows `db.add(user)` back to `User(password=…)` | DPDP-SEC-03, SECB-PWD-01 | 38b2030 |
| 2026-11-29 | Dogfooding (fix prompt review) | Diffs showed `password=[REDACTED:SECRET]`, hiding the change | Redaction keeps code indirections, still redacts literals | DPDP-SEC-03 | 38b2030 |
| 2026-11-29 | Eval harness (rag-app) | `col.query(...)` without tenant filter not flagged | Track variables bound to vector collections/indexes | LLM08-VEC-01 | milestone 3–4 commit |
| 2026-11-30 | Self-scan in CI | Regex literal flagged as plain HTTP; Batch job `.name` flagged as a person's name | URL detector requires a well-formed URL; `.name` FP suppressed with a reason and queued as a detector improvement | SECB-TLS-01, DPDP-SEC-02 | milestone 3–4 commit |

## Seeding with real user feedback (Needs DV)

After each pilot call or demo, add an entry to `config/feedback_log.yaml` with: date, source (role and
sector, never a name), the feedback in their words, the change, the rules affected, and the commit.
