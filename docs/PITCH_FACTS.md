# Pitch facts: every number we might say on stage

Rule: if it isn't in this table, don't say it. "Checked" = the date someone verified the source.
Regulatory facts marked † come from secondary sources and must be hedged ("reportedly", "per law-firm
summaries") until checked against the official text (see `docs/LEGAL_REVIEW_TODO.md`).

## Regulation

| Fact | Value | Source | Checked |
|---|---|---|---|
| DPDP Rules notified | 14 Nov 2025 | PIB, "DPDP Rules, 2025 Notified" (17 Nov 2025): https://static.pib.gov.in/WriteReadData/specificdocs/documents/2025/nov/doc20251117695301.pdf | 2026-11-29 |
| DPDP phase-in | 18 months | same PIB document | 2026-11-29 |
| Most DPDP Rules obligations apply from | ≈13 May 2027 (18 months from the 13 Nov 2025 gazette)† | gazette text quoted by SCC Online / Bar & Bench; PIB confirms 18 months | 2026-11-29 |
| Consent Manager rule (Rule 4) | one year after publication (≈13 Nov 2026)† | same secondary sources | 2026-11-29 |
| Max DPDP penalty: security safeguards failure | ₹250 crore | PIB document above (Schedule to the DPDP Act) | 2026-11-29 |
| Max DPDP penalty: breach notification failure; children's data | ₹200 crore each | PIB document above | 2026-11-29 |
| Max DPDP penalty: other violations | ₹50 crore | PIB document above | 2026-11-29 |
| Response time for Data Principal requests | within 90 days | PIB document above | 2026-11-29 |
| RBI: payment system data stored only in India | circular of 6 Apr 2018, para (i) | https://rbi.org.in/scripts/NotificationUser.aspx?Id=11244&Mode=0 | 2026-11-29 |
| RBI Digital Lending Directions 2025: no access to contacts, call logs, files, telephony | para 12(i), 8 May 2025 | https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=12848&Mode=0 | 2026-11-29 |
| RBI Digital Lending: data stored only in servers in India | para 13(iv) | same | 2026-11-29 |
| CERT-In: incidents reported within 6 hours, logs kept 180 days | Directions of 28 Apr 2022† | cert-in.org.in (pack references unverified) | 2026-11-29 |
| India AI Governance Guidelines released | 5 Nov 2025 | NeGD/MeitY press release (negd.gov.in) | 2026-11-29 |
| IT Rules amendment on AI-generated content labelling in force | 20 Feb 2026† | Business Today / Bar & Bench reports | 2026-11-29 |
| EU AI Act high-risk (Annex III) obligations | 2 Dec 2027 (Digital Omnibus)† | FPF, Pinsent Masons summaries | 2026-11-29 |
| OWASP Top 10 for LLM Applications | 2025 edition (LLM01 Prompt Injection … LLM10 Unbounded Consumption) | https://genai.owasp.org/llm-top-10/ | 2026-11-29 |
| OWASP Top 10 for Agentic Applications | 2026 edition, published 9 Dec 2025 (ASI01 Agent Goal Hijack …) | https://genai.owasp.org/top-10-for-agentic-applications-2026/ | 2026-11-29 |

## Product (measured by us)

| Fact | Value | Source | Checked |
|---|---|---|---|
| Compliance packs / rules | 16 packs, 166 rules (125 automated or hybrid) | `privtrace packs validate` | 2026-11-30 |
| Rules with references verified against official text | 63 of 166 (the rest listed for legal review) | `docs/LEGAL_REVIEW_TODO.md` | 2026-11-30 |
| Detection on golden repos | 100% precision, 100% recall on 7 labelled repos (20 TP, 0 FP, 0 FN) | `evals/RESULTS.md` | 2026-11-29 |
| Autopilot fix rate | templates 5/11; Gemini 3.5 Flash agent 5/11; Gemini 3.1 Pro agent 4/11 (agent-only, deterministic acceptance) | `evals/RESULTS.md` | 2026-11-29 |
| Demo: Autopilot on demo-app | score 6.1 → 57.0, 3/3 targets fixed, no AI needed, CI gate green with 9 fixed findings | `scripts/demo_autopilot.sh` | 2026-11-29 |
| Verify on demo-app-fixed | PASS on Postgres (incl. pgvector), Redis, logs; signed certificate | same | 2026-11-29 |
| AI cost per scan | ≈ $0.0015 (≈ ₹0.14), Vertex AI asia-south1 | `evals/RESULTS.md`, `docs/UNIT_ECONOMICS.md` | 2026-11-29 |
| Gemini processing location (default) | India: Vertex AI asia-south1 (Mumbai) | `config/models.yaml` | 2026-11-29 |
| Self-scan score | 100/100 (security + OWASP LLM + DPDP) | `.github/workflows/privtrace-self.yml` | 2026-11-30 |
| Automated tests | 450 | `pytest` | 2026-11-30 |
| v3 built in | 2 days (29–30 Nov 2026), 9 milestones | git history, `/changelog` | 2026-11-30 |
| Live traction | read `/stats` on the day; never quote from memory | production DB | on stage |

## Don't say

- "Compliant" or "non-compliant" in any form. Say "rule passed / failed / needs review".
- A penalty "you will pay". Say "maximum statutory penalty, not a prediction".
- Dates marked † as certain.
