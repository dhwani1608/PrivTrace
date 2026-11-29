# PrivTrace v3: finals plan

Brief: `privtrace_v3_finals_prompt.md`. Branch: `feature/v3`, cut from `origin/main` at `6b76916`
(v2 was merged as PR #2). `main` is not touched: a push to `main` redeploys Cloud Run through the
Cloud Build trigger.

## 1. Current state (checked 2026-11-29)

| Area | State |
|---|---|
| Scan → report → UI | Works. One `run_scan()` for CLI, API and the Cloud Run Job entry point. 242 tests pass. |
| v2 fix prompts | Done: per rule, per file, fix-all; JSON/HTML/React/`privtrace prompt`. |
| v2 CI gate | Done: `.privtrace.yml`, fingerprints, baselines, SARIF, PR comment, GitHub Action, `--upload` + CI history view. Not done: GHCR image never published (needs a tag). |
| Verify | `verify/canary.py` runs a canary deletion test against Postgres, Redis and logs. No certificate, no signature, no file-storage/pgvector searchers. |
| Packs | 5 packs (DPDP, IT Act/SPDI, CERT-In, GDPR subset, security baseline); every reference `reference_verified: false`; no `status`, `effective_date` or `applies_to`. |
| AI | `ai/gateway.py` is the single Gemini path (redaction, ≤40-line snippets, Pydantic JSON). One model from `GEMINI_MODEL`, no router, no usage tracking; an error is logged as just its class name. |
| Production | **Down.** See §5 and `docs/INCIDENTS.md`. |
| Deploy | Single container (`Dockerfile`: React build + FastAPI) on Cloud Run `privtrace` / `asia-south1`, built by a Cloud Build trigger on `main`. SQLite in `/tmp`, `maxScale=1`, TCP startup probe, no liveness probe, no `/healthz`. |

## 2. Architecture changes

- **Startup resilience:** `/healthz` (liveness, no I/O) and `/readyz` (DB, packs, AI status). The DB
  engine is created lazily and retried; a failing DB never stops the process from listening.
- **AI layer → `ai/router.py` + `ai/usage.py`:** tasks map to models in `config/models.yaml`;
  every response's `usage_metadata` becomes a `UsageRecord` (scan id, task, model, tokens, cost from
  `config/pricing.yaml`). A circuit breaker stops AI for the rest of a scan after 401/403/404 and backs
  off on 429. `AI_BACKEND=vertex|gemini_api`.
- **Packs v3 schema:** pack `status` (`in_force|upcoming|voluntary|standard`), rule `effective_date`
  and `applies_to`; `config/profiles.yaml` defines sector presets. The schema is exported as JSON Schema
  and every pack is validated in CI.
- **New fact extractors (`scanner/extra/`):** Android manifest permissions, infra region/host config
  (Terraform, k8s, compose, `.env`, YAML/JSON), MCP configs, frontend AI-disclosure strings, LLM call
  analysis (token limits, timeouts, system prompts, tools, vector filters, output sinks), card data.
  They add `ConfigFact`s, so the engine and rule results stay unchanged.
- **Autopilot (`autopilot/`):** a Gemini function-calling agent over a sandboxed copy of the repo
  (`read_file`, `search_code`, `propose_patch`, `run_tests`). A patch is accepted only when it applies,
  tests pass and a deterministic re-scan shows the target rule passing with no new findings. Output
  is a GitHub App PR, or a `.patch` file plus PR body when no App credentials are set.
- **Certificates (`verify/certificate.py`):** an Erasure Proof Certificate (JSON + HTML), signed
  with Cloud KMS (asymmetric EC P-256) or a local dev key, with a public `/verify/<cert-id>` route.
- Later milestones add `blast/`, `mcp_server/`, `assistant/`, `notices/` and `evals/`.

## 3. Milestones

Status legend: ✅ done · 🟡 partial (see notes) · ⬜ not started

| # | Milestone | Status |
|---|---|---|
| 0 | Production reliability | 🟡 code done and the smoke test passes on a local prod-like container; live URL is blocked on billing (Needs DV) |
| 1 | Compliance packs v3 + detectors + profiles | ✅ 16 packs / 166 rules, 8 profiles, new detectors, per-rule pass/fail tests (JS/TS tree-sitter deferred) |
| 2 | Autopilot + Erasure Proof Certificate | ⬜ |
| 3 | Model router + cost meter + eval harness | ⬜ |
| 4 | Real-user validation features | ⬜ |
| 5 | Breach Blast Radius | ⬜ |
| 6 | MCP server | ⬜ |
| 7 | Readiness timeline + Ask PrivTrace + notice generator | ⬜ |
| 8 | Scale-ready architecture | ⬜ |
| 9 | GTM + velocity surfaces | ⬜ |

## 4. Decisions

1. **Branch from `origin/main`, not from `feature/v2-fix-prompts-ci`.** v2 is already merged; the
   branch fast-forwarded cleanly.
2. **Production outage is a billing problem, not a code crash.** Cloud Run logs say
   `The request failed because billing is disabled for this project.` (500, 0 ms, before the
   container is even reached), and Gemini returns `403 Your billing account has an outstanding balance`.
   I still made startup and AI errors resilient, as the brief asks, but the outage needs DV (see Needs DV).
3. **`/healthz` + `/readyz` plus public aliases `/live` + `/ready`.** Cloud Run's front end reserves
   some public paths ending in "z" (Cloud Run "known issues" docs). Probes reach the container
   directly, so they use `/healthz`; the smoke test and uptime check use `/ready`.
4. **AI circuit breaker on 400/401/403/404, backoff on 429/5xx (1 s, 2 s).** 400 is included because
   a bad model or config fails every call the same way.
5. **Deploy config as a declarative service YAML** (`deploy/cloudrun-service.yaml` +
   `scripts/deploy_cloudrun.sh`), not changed in place on the live service: the HTTP probes need the
   new image's `/healthz`, and applying them to the old image would fail its startup probe. So I did
   not mutate production. It deploys when DV merges to `main` or runs the script.
6. **DPDP Rules / Act PDFs on meity.gov.in and indiacode.nic.in refuse automated fetches (403).**
   I did not work around that. Facts confirmed from the official PIB explainer (penalty ceilings,
   notification on 14 Nov 2025, 18-month phase-in) are cited to it. Rule numbers that only secondary
   sources confirm stay `reference_verified: false`.

7. **Facts, not new engine paths.** All new detectors (`scanner/extra.py`) emit `ConfigFact`s and
   nine generic, parameterised checks (`rules/checks_v3.py`) read them, so packs stay data. New
   rules mostly reuse `config_findings` / `mechanism_present` with params.
8. **Heuristic signals never fail a rule on their own.** Keyword evidence (MFA, GPC, human
   oversight, AI disclosure, ...) can only *pass* a rule; a missing signal is `needs_review` (CCPA
   GPC is the one exception, because a business that shares data must honour GPC). Unambiguous
   code evidence (READ_CONTACTS in a manifest, CVV columns, eval(model output)) fails.
9. **OWASP LLM: cite the 2025 edition**, the list OWASP's /llm-top-10/ page presents and the
   published PDF. A 2026 web edition with renumbered entries exists; each rule carries its 2026 id
   in `tags`, so switching later is a data change.
10. **DPDP dates count from 13 Nov 2025** (the earlier of the reported gazette dates): Rule 4 →
    13 Nov 2026 (in force), everything else → 13 May 2027. Earlier is safer for a deadline.
11. **Effective dates inherit from the pack** unless a rule overrides them; `privtrace packs validate`
    and a test ensure every rule resolves to a date. Rules may also override `status` (e.g. the
    binding IT Rules 2026 labelling rules inside the voluntary India AI pack).
12. **`reference_verified: true` only where I read the official text**: RBI (rbi.org.in circular
    and FAQ, Digital Lending Directions) and OWASP (genai.owasp.org). Everything else stays false and
    is listed in `docs/LEGAL_REVIEW_TODO.md` with the open research questions.
13. **Profiles in `config/profiles.yaml`** (new `config/` dir, copied into the image), not in
    `packs/`: the pack loader globs `packs/*.yaml`, and profiles aren't packs.
14. **JS/TS tree-sitter sink detection deferred.** Text-level detectors already cover JS/TS for
    regions, processors, AI disclosure, dependency pins and signals; full taint for JS/TS is a Month-2
    item in the 90-day plan.
15. **ABDM / health data pack skipped** (optional): no code-relevant official requirements were
    found quickly enough; HIPAA covers the US health subset.
16. **PrivTrace's own artifacts are excluded from signal scanning** (`.privtrace*`, reports):
    baselines quote rule titles, which otherwise looked like consent-withdrawal evidence.

## 5. Needs DV

- **GCP billing:** settle the outstanding balance on the billing account behind project `privtrace`
  (AI Studio and Cloud Billing). Until then, Cloud Run returns 500/503 and every Gemini call returns 403.
  Then deploy: `PROJECT=privtrace REGION=asia-south1 scripts/deploy_cloudrun.sh` and run
  `scripts/smoke_test.sh https://privtrace-836138728232.asia-south1.run.app`.
- **Legal text download:** fetch the DPDP Rules 2025 gazette PDF and the DPDP Act PDF from
  meity.gov.in yourself (they block automated clients) so the rule numbers can be verified.
