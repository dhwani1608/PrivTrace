# 90-day plan (draft for the founders to finalise)

Based on what is built today (see `PLAN-v3.md`). The DPDP obligations land around 13 May 2027, about
5 months out. This plan uses the first 3 of those months to get paying pilots in fintech and AI
SaaS before the deadline rush.

## Before day 1 (this week)

- Settle GCP billing; deploy (`scripts/deploy_cloudrun.sh`); run `deploy/setup_scale.sh`.
- Move to Cloud SQL; create the KMS key; register the GitHub App (`docs/AUTOPILOT.md`).
- `scripts/smoke_test.sh` green against production; uptime check and dashboard live.

## Month 1: distribution and the first 50 repos

| Goal | How | Metric |
|---|---|---|
| GitHub Marketplace listing | Publish the Action (`action.yml`, GHCR image) and the GitHub App | listing live |
| 50 repos scanned | Free public-repo scan on the landing page; post "State of DPDP readiness" once ≥ 5 public scans | `/stats` repos_scanned ≥ 50 |
| 10 design partners | Founders' network in Indian fintech / AI SaaS; Ahmedabad + Bengaluru meetups; one CA firm | 10 repos with CI gate installed |
| Tune on real feedback | Weekly review of precision per rule (admin Feedback tab); fix any rule below 70% precision | every change logged in `config/feedback_log.yaml` |
| Legal review | A data-protection lawyer verifies the references in `docs/LEGAL_REVIEW_TODO.md`, DPDP and RBI first | ≥ 120 of 166 references verified |

## Month 2: JS/TS and paid pilots

| Goal | How | Metric |
|---|---|---|
| JS/TS data-flow analysis | tree-sitter parser behind the existing `LanguageParser` protocol; sinks for console/pino/winston, fetch/axios, the OpenAI/Gemini/Anthropic SDKs | eval harness gets 3 JS/TS repos; recall ≥ 90% |
| 5 paid pilots | Startup tier (placeholder ₹4,999 / repo / month); Pro for 2 regulated fintechs (Autopilot + certificates) | ₹ MRR, signed pilots |
| Autopilot quality | Agent prompt + tool tuning against the eval harness; more templates (consent withdrawal, TTLs, region pins) | Autopilot fix rate on evals ≥ 60% |
| Activation | Onboarding < 60 s, measured; "Fix these 3 first" → Autopilot in one click | activation (scan → fix) ≥ 30% |

## Month 3: assurance and channels

| Goal | How | Metric |
|---|---|---|
| SOC 2 / ISO 27001 control mapping | Map existing rules to SOC 2 CC6/CC7 and ISO 27001 Annex A controls as new packs (data, not code) | 2 new packs |
| Resellers | CA firms and law firms doing DPDP readiness: white-label report + certificates, revenue share | 3 partners |
| DPDP deadline campaign | "State of DPDP readiness" report + countdown; webinar with a partner law firm | waitlist ≥ 300 |
| Enterprise readiness | Per-tenant quotas, SSO, VPC-hosted option (Cloud Run Jobs already isolate work) | 1 enterprise trial |

## Google for Startups credit ($10K): how it is spent

| Line | Estimate | Why |
|---|---|---|
| Vertex AI (Gemini, asia-south1) | ~$2,500 | Measured ≈ $0.0015 per scan, so 1M scans ≈ $1,500. Plus Autopilot agent runs and Ask PrivTrace; evals per model release. |
| Cloud Run service + Jobs | ~$2,500 | min-instances = 1 for the API; per-scan job executions (2 vCPU). |
| Cloud SQL (Postgres, HA in month 3) | ~$2,000 | Scans, usage, feedback, certificates. |
| Evals and model comparisons | ~$1,000 | `privtrace eval` across Gemini releases, including the pro tier on the global endpoint. |
| BigQuery, Pub/Sub, KMS, Logging, Storage | ~$500 | Small at our volume. |
| Buffer | ~$1,500 | Load tests before the May 2027 rush. |

Numbers to be refreshed from the admin **AI Economics** page once production traffic exists.
