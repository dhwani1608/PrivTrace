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
- **AI layer → `ai/router.py`, `ai/client.py` (RoutedTransport) + `ai/pricing.py`:** tasks map to models in
  `config/models.yaml`; every response's `usage_metadata` becomes a usage record (`ai_usage` table) (scan id, task, model, tokens, cost from
  `config/pricing.yaml`). A circuit breaker stops AI for the rest of a scan after 401/403/404 and backs
  off on 429. `AI_BACKEND=vertex|gemini_api`.
- **Packs v3 schema:** pack `status` (`in_force|upcoming|voluntary|standard`), rule `effective_date`
  and `applies_to`; `config/profiles.yaml` defines sector presets. The schema is exported as JSON Schema
  and every pack is validated in CI.
- **New fact extractors (`scanner/extra.py`):** Android manifest permissions, infra region/host config
  (Terraform, k8s, compose, `.env`, YAML/JSON), MCP configs, frontend AI-disclosure strings, LLM call
  analysis (token limits, timeouts, system prompts, tools, vector filters, output sinks), card data.
  They add `ConfigFact`s, so the engine and rule results stay unchanged.
- **Autopilot (`autopilot/`):** a Gemini function-calling agent over a sandboxed copy of the repo
  (`read_file`, `search_code`, `propose_patch`, `run_tests`). A patch is accepted only when it applies,
  tests pass and a deterministic re-scan shows the target rule passing with no new findings. Output
  is a GitHub App PR, or a `.patch` file plus PR body when no App credentials are set.
- **Certificates (`verify/certificate.py`):** an Erasure Proof Certificate (JSON + HTML), signed
  with Cloud KMS (asymmetric EC P-256) or a local dev key, with a public `/verify/<cert-id>` route.
- Later milestones add `blast/`, `mcp_server/`, `assistant.py`, `privacy_notice.py`, `readiness.py`,
  `evals/`, `dispatch.py`, `analytics.py` and the public / admin surfaces.

## 3. Milestones

Status legend: ✅ done · 🟡 partial (see notes) · ⬜ not started

| # | Milestone | Status |
|---|---|---|
| 0 | Production reliability | 🟡 code done and the smoke test passes on a local prod-like container; live URL is blocked on billing (Needs DV) |
| 1 | Compliance packs v3 + detectors + profiles | ✅ 16 packs / 166 rules, 8 profiles, new detectors, per-rule pass/fail tests (JS/TS tree-sitter deferred) |
| 2 | Autopilot + Erasure Proof Certificate | ✅ demo runs end to end offline (6.1 → 57.0, CI green, Verify PASS, signed cert); real PR + KMS key need DV |
| 3 | Model router + cost meter + eval harness | ✅ real Vertex AI (asia-south1) runs; RESULTS.md for 3 configs (templates + 2 Gemini models) |
| 4 | Real-user validation features | ✅ feedback + precision per rule, suggestions, share links, fix-first card, stage names, skip checklist, dogfood CI (self-scan 100/100); real user feedback to seed (DV) |
| 5 | Breach Blast Radius | ✅ simulator + cited DPDP/GDPR maxima + reduce-the-radius + Rule 7 drafts (en template; hi/gu via Gemini, live-tested) |
| 6 | MCP server | ✅ stdio + HTTP, 5 read-only tools, allowlist, no network; stdio round trip tested |
| 7 | Readiness timeline + Ask PrivTrace + notice generator | ✅ live-tested on Vertex (grounded, cited answers); notice en template + hi/gu via Gemini |
| 8 | Scale-ready architecture | ✅ code + infra scripts (Jobs/PubSub/GCS/BigQuery/dashboard); not applied to the live project (Needs DV) |
| 9 | GTM + velocity surfaces | ✅ landing (live countdown, free scan, waitlist, pricing, founders), /changelog, /stats, State of DPDP, admin Traction, PITCH_FACTS, 90_DAY_PLAN |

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

17. **Autopilot tries the deterministic template before the agent.** It is free, instant and
    reproducible, and it keeps the demo working while Gemini is unavailable (billing). The agent
    (pro model from `config/models.yaml`) takes findings with no template or a rejected template.
18. **Acceptance = every rule in the detector group `passed` + no new fingerprints + tests + compile.**
    Rules sharing a detector (e.g. DPDP-SEC-02 and LLM02-PII-02) are fixed together, so one patch
    isn't counted twice. `needs_review` after the patch is not "passing".
19. **The agent sees redacted code; patches are search/replace on the redacted view, applied
    line-for-line to the real file.** Real identifiers stay in place, and patches containing
    `[REDACTED…]` are refused, so identifiers never need to be sent to Gemini.
20. **Fix-template helpers (`redact_pii`, `hash_password`) are inserted into the patched file**,
    using stdlib only (re, hashlib.scrypt). This avoids new dependencies in customer repos.
    `hashlib.scrypt` / `pbkdf2_hmac` are now recognised as password hashing.
21. **Redaction no longer hides code indirections** such as `password=req.password` or
    `password=hash_password(...)` (they are not secret values). Literal values are still redacted.
22. **The server stores only the redacted Autopilot report and the PR body**, never an applyable
    patch. A real patch comes from the GitHub App PR or from `privtrace autopilot` run locally, so
    customer code is never persisted server-side.
23. **Signatures are ECDSA P-256/SHA-256 over canonical JSON**, with the public key embedded, so
    anyone can verify a certificate with standard tools. KMS is reached over REST with ADC
    (google-auth), so there is no google-cloud-kms dependency. Uploads are accepted only if signed
    by this server's KMS or local key.
24. **The certificate carries no canary value, only its SHA-256**, plus the evidence-bundle hash.
25. **Autopilot runs in-process (background task) for now**; `privtrace.autopilot.job` is the Cloud Run
    Job entry point and `docs/AUTOPILOT.md` has the job spec and egress lock-down. Dispatching
    from the API is part of Milestone 8.
26. **Model ids moved to `config/models.yaml`** (Gemini 3.x family, as listed by models.list on
    2026-11-29; the pricing page says 2.5 models are retired from 1 Dec 2026). `GEMINI_MODEL`
    still overrides `explain`.

27. **Vertex AI in asia-south1 is the default backend** (`config/models.yaml backend: vertex`). It keeps
    snippets in India, bills to the GCP project and needs no API key. I enabled `aiplatform.googleapis.com`
    on project `privtrace` (reversible, no cost until used) because the brief makes Vertex the
    recommended production setting. Model availability was probed on 2026-11-29: asia-south1 has
    gemini-3.5-flash and -flash-lite; the pro tier (gemini-3.1-pro-preview) is only on `global`, so
    pro is opt-in (`PRIVTRACE_MODEL_AUTOPILOT=gemini-3.1-pro-preview@global`).
28. **Explanations use gemini-3.5-flash-lite**, the cheapest model with a verbatim official price and
    available in India. Measured: about $0.0015 (₹0.14) per scan.
29. **AI turns on only when credentials are discoverable** (ADC on Vertex, or a key on the Gemini API).
    Offline runs and CI never attempt AI calls. `--gcloud-token` uses short-lived gcloud credentials
    for local evals.
30. **Prices only from the official page, flagged when unverified.** gemini-3.5-flash has no published
    price, so costs for it are shown as "price not published", never as $0. Vertex prices are assumed
    equal to Gemini API prices and flagged as estimates (the Vertex pricing page could not be read).
    FX is the FBIL reference rate (19 Nov 2026).
31. **Context caching:** explicit caching is not confirmed for the chosen models on the pricing page.
    Every call shares a fixed system-instruction prefix (eligible for implicit caching), and cached
    tokens are recorded from `usage_metadata`. **Batch API:** `privtrace scan --ai-batch` submits
    explanations as one batch job at the batch rates. It is tested with a fake client, not yet run live.
32. **Eval labels come from fixture intent, not scanner output.** The rag-app fixture exposed a real false
    negative (vector collection held in a variable), which was fixed. Autopilot model rows run agent-only,
    so they measure the model; the templates row is the deterministic baseline.
33. **Dogfooding fixes vs. suppressions.** Real bugs were fixed: the plain-HTTP detector matched a regex
    literal; the certificate write. One genuine false positive (`job.name` treated as a person's name)
    is suppressed inline with a reason and logged in `config/feedback_log.yaml` as a detector improvement.
34. **Share links carry no code:** prompts, diffs and AI code suggestions are stripped, and evidence
    snippets are redacted. Links expire (7 days by default, max 30) and are sent with `noindex`.
35. **Penalties are cited maxima, never predictions.** DPDP amounts are from the official PIB explainer.
    The "sum of applicable maxima" is labelled as such, because whether maxima stack is for the Board
    to decide. GDPR Art. 83 amounts are flagged unverified.
36. **Breach notices: English is a deterministic template; Hindi and Gujarati are Gemini translations.**
    A translation is kept only if the DRAFT label and placeholders survive. Prompts carry only data
    categories and field names, never values (leak-tested). Rule 7 items not in the PIB summary (the
    72-hour detailed report) are marked "verify against Rule 7".
37. **MCP server tools are deterministic and offline.** The MCP Python SDK 2.x (`MCPServer`) is an
    optional extra (`privtrace[mcp]`). Client config formats were checked against the Antigravity and
    Gemini CLI docs on 2026-11-30.
38. **Milestones 3–6 landed in one commit** because they share the API module and the frontend client.
    The commit message lists each milestone's changes.

39. **Ask PrivTrace works over the stored, redacted report**, not code (code is deleted after a scan).
    Citations are checked against what the tools returned: unsupported ones are removed, and an
    answer with no grounded citation is labelled unverified. The model gets today's date and the
    scan's deadlines as context, and on the last step tools are disabled so it must answer.
40. **`due_by` means "obligations that start between today and that date"**, so "what blocks May
    2027" returns what that deadline adds, not everything already in force. Live answer: the 5 DPDP
    findings, all cited, in one tool call.
41. **The privacy notice is facts from code plus explicit placeholders.** Purposes, retention periods
    and contacts can't be read from code, so they stay `[PLACEHOLDERS]`. Engineering notes in the
    draft call out gaps (missing withdraw path, incomplete erasure) before anything is promised to users.

42. **Pub/Sub push → Cloud Run Jobs, with `inline` as the default.** Pub/Sub gives retries and a
    dead-letter topic without a worker fleet; the push endpoint verifies the OIDC token and is hidden
    (404) unless configured. `inline` keeps local and docker compose unchanged.
43. **All Google APIs over REST + ADC** (Run Admin, Pub/Sub, GCS, BigQuery, KMS). This avoids five client
    libraries in the image, and fake sessions make it all testable offline.
44. **No Memorystore.** Pub/Sub is the queue and nothing needs a shared cache. Revisit when per-tenant
    quotas need sub-second counters.
45. **BigQuery rows are anonymised by construction** (salted hash, day, size buckets, statuses), and
    the readiness report suppresses per-rule stats below 5 scans.
46. **I did not apply the scale-out infra to the live project.** It needs billing restored, and it changes
    production; `deploy/setup_scale.sh` is ready to run.

47. **Privacy-friendly analytics by construction:** a page-view counter per (day, path) with no
    cookies, IP or user agent. The waitlist stores email + sector with explicit single-purpose consent
    and a delete link. The free-scan rate limit is in memory per instance; per-tenant quotas in the DB
    come with paid tiers.
48. **`/changelog` is generated from git subjects** (`privtrace changelog` → `config/changelog.json`,
    shipped in the image, since `.git` is not). Diffs and author emails are never included.
49. **State of DPDP readiness** uses only public-repo scans and publishes per-rule numbers only at
    ≥ 5 scans.

## 5. Needs DV

- **GCP billing:** settle the outstanding balance on the billing account behind project `privtrace`
  (AI Studio and Cloud Billing). Until then, Cloud Run returns 500/503 and every Gemini call returns 403.
  Then deploy: `PROJECT=privtrace REGION=asia-south1 scripts/deploy_cloudrun.sh` and run
  `scripts/smoke_test.sh https://privtrace-836138728232.asia-south1.run.app`.
- **GitHub App for Autopilot PRs:** register the app (contents + pull_requests write), store the
  key in Secret Manager, install it on the demo repo (`docs/AUTOPILOT.md`). Until then Autopilot
  writes `autopilot.patch` + `PR_BODY.md`.
- **Cloud KMS signing key:** create `erasure-certs` (EC P-256, HSM) in `asia-south1` and grant
  the service account signerVerifier (`docs/DEPLOY_GCP.md` §8). Until then certificates use a local
  dev key and say so.
- **Live agent run:** the Gemini agent loop is tested with a scripted model only, because the
  API key returns 403 (billing). Run `privtrace autopilot demo-app --rule LLM01-INJ-01` once
  billing is restored.
- **Seed real feedback:** add pilot/demo feedback to `config/feedback_log.yaml` (role + sector, no names).
- **Admin token on Cloud Run:** set `PRIVTRACE_ADMIN_TOKEN` (Secret Manager) to open the admin pages.
- **Vertex prices / gemini-3.5-flash price:** confirm on the Vertex pricing page and update
  `config/pricing.yaml` so autopilot cost per fix on the default model is computed.
- **Service account role:** grant the Cloud Run service account `roles/aiplatform.user` (Vertex) if it
  lacks Editor.
- **Run `deploy/setup_scale.sh`** after billing is restored (jobs, Pub/Sub, bucket, BigQuery, dashboard,
  uptime), then migrate SQLite → Cloud SQL (`docs/DEPLOY_GCP.md` §2) so history survives restarts.
- **Legal text download:** fetch the DPDP Rules 2025 gazette PDF and the DPDP Act PDF from
  meity.gov.in yourself (they block automated clients) so the rule numbers can be verified.

- **GitHub App install URL:** set `VITE_GITHUB_APP_URL` at frontend build time to show "Install the
  GitHub App" on the landing page.
- **Founders to finalise:** pricing tiers (placeholders in `docs/UNIT_ECONOMICS.md` and on the landing
  page) and `docs/90_DAY_PLAN.md`.
- **Merge `feature/v3` → `main`** when ready (triggers the Cloud Build deploy). Nothing has been pushed.

## 6. Final summary (2026-11-30)

### Done
| # | What | Evidence |
|---|---|---|
| 0 | Root cause of the outage found (GCP billing), resilient startup, `/healthz` `/readyz`, useful Gemini errors + circuit breaker, probes/min-instances spec, smoke test, incident write-up | `docs/INCIDENTS.md`; smoke test PASSED on the prod-like container |
| 1 | 16 packs / 166 rules with status, effective dates, applies_to; 8 sector profiles; new detectors; a pass + fail fixture for every automated rule | `privtrace packs validate`; `tests/test_packs_v3.py` |
| 2 | Autopilot (templates → Gemini agent, deterministic acceptance, GitHub App PR or patch), Verify + KMS-signed Erasure Proof Certificate, public `/verify/<id>` | `scripts/demo_autopilot.sh`: 6.1 → 57.0, CI green, Verify PASS, signed cert |
| 3 | Model router (Vertex asia-south1), cost meter, AI Economics page, Batch API path, eval harness with real model runs | `evals/RESULTS.md`, `docs/UNIT_ECONOMICS.md` |
| 4 | Feedback + precision per rule, suggestions, share links, fix-first card, onboarding polish, dogfooding (100/100) | admin Feedback tab; `.github/workflows/privtrace-self.yml` |
| 5 | Breach Blast Radius with cited maxima, reduce-the-radius, Rule 7 drafts in en/hi/gu | `tests/test_blast.py`; live Hindi draft |
| 6 | MCP server (stdio + HTTP), 5 read-only tools | `docs/MCP.md`; stdio round-trip test |
| 7 | Readiness countdown, Ask PrivTrace (grounded, cited), privacy notice generator | live answers on Vertex; `tests/test_readiness_assistant.py` |
| 8 | Cloud Run Jobs via Pub/Sub, GCS staging, JSON logs + traces, BigQuery metrics, dashboard, architecture doc | `docs/ARCHITECTURE.md`, `deploy/setup_scale.sh` |
| 9 | Landing, /changelog, /stats, State of DPDP, traction, pitch facts, 90-day plan | `docs/PITCH_FACTS.md`, `docs/90_DAY_PLAN.md` |

450 automated tests pass, including leak tests (no fixture PII reaches Gemini, prompts or drafts) and
no-network tests (CI with AI off; MCP tools).

### Left / not verified live
- The live URL is still down until billing is settled; nothing has been deployed from this branch.
- GitHub App PRs and Cloud KMS signing are implemented and tested against mocks; real credentials and
  the key are Needs DV.
- The scale-out infra (`deploy/setup_scale.sh`) has not been applied to the project.
- The Batch API path is tested with a fake client only.
- JS/TS taint analysis is deferred (text-level detectors cover JS/TS for regions, disclosures, pins).
- About 100 legal references await human verification (`docs/LEGAL_REVIEW_TODO.md`).
- Real user feedback still needs to be seeded.

### How to demo each feature
| Feature | Demo |
|---|---|
| Reliability | `scripts/smoke_test.sh <url>`; `/ready` JSON |
| Packs + profiles | UI step 2: pick "Fintech lender" → RBI packs pre-selected, status badges and next dates |
| Autopilot → CI → Verify → certificate | `docs/DEMO_AUTOPILOT.md` (2 minutes, offline-capable) |
| AI Economics + evals | UI → Admin (token) → AI Economics / Evals |
| Feedback / share / fix-first | Report → any finding 👍/👎; Share; Overview card |
| Blast Radius + breach notices | Report → Data flow → "Simulate breach: log" → Draft breach notices |
| MCP | `docs/MCP.md` §Demo in Claude Code / Gemini CLI |
| Readiness + Ask + notice | Report → Overview countdown; "Ask & notices" → "Which findings block the May 2027 deadline?" |
| Scale story | `docs/ARCHITECTURE.md` diagram + "10k repos/day" |
| GTM | `/`, `/stats`, `/changelog`, `/state-of-dpdp`; `docs/PITCH_FACTS.md` |
