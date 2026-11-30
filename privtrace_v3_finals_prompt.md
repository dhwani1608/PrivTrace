# PrivTrace v3: finals build (top 20 → #1)

You're working on **PrivTrace**, a compliance scanner that's already built and running in this repo. It scans a codebase against compliance packs the business selects (DPDP, IT Act/SPDI, CERT-In, GDPR subset, security baseline), scores it and shows what to fix. It's deployed on Google Cloud Run (`asia-south1`) and uses Gemini through `google-genai`. Earlier briefs added AI fix prompts and a CI gate. Check how much of that is actually done.

We're in the **top 20 of Startup Buildathon 2026 (Google track)**. Judges weight four things equally:
1. **Product craft and early validation:** a live product that delights real users, shaped by real feedback.
2. **Google AI mastery and scale-ready architecture:** Google AI and Cloud are core to the magic, defensible as models improve, ready to scale.
3. **Commercial clarity, AI costs and first users:** who pays, what AI compute really costs, how to win the first 10–50 users.
4. **Founder velocity and 90-day launch readiness.**

This brief adds the features and compliance packs that move us to #1. Every milestone should clearly serve at least one of these criteria.

## How to work (autonomous mode)

- **Don't stop to ask me anything.** Make the best call yourself and keep going.
- First, read the repo plus any existing `PLAN.md` / `PLAN-v2.md`. Then write `PLAN-v3.md` with:
  - the current state: what works, and what from v2 is unfinished
  - the architecture changes and the milestone list
  - a **"Decisions"** section where you log every judgement call with a one-line reason
  - a **"Needs DV"** section for anything you're blocked on (credentials, GitHub App registration, GCP permissions, legal verification). Skip those parts and continue.
- Go through the milestones in order. After each one: run all tests, fix failures, commit with a clear message, and update `PLAN-v3.md`.
- Never break the existing scan → report → UI flow. Keep a working, deployable `main` at all times, and work on a branch like `feature/v3`.
- At the end, write a short summary: what's done, what's left, how to demo each feature.

## Hard rules (unchanged, still apply everywhere)

- **Never invent legal citations.** Every rule needs a `reference` and an official `source_url`.
  - Research each new framework from official sources (government, regulator or standards-body sites) using web search and fetch.
  - If you can't verify a section or paragraph number, set `reference_verified: false` and add it to `docs/LEGAL_REVIEW_TODO.md`. Don't guess.
- **Deterministic first.** Pass/fail and the CI gate come only from deterministic checks. Gemini explains, classifies ambiguous fields, suggests fixes, writes drafts and answers questions. It never flips a rule result.
- **Engineering evidence, not legal advice.** The disclaimer goes on every report, certificate, notice draft and breach-notice draft. Never output "compliant" or "non-compliant". Use rule passed / failed / needs review.
- **Customer code is protected.**
  - Redact identifiers before any Gemini call, and send only small snippets.
  - Delete cloned or uploaded code after a scan.
  - Never log raw PII.
  - AI is off by default in CI.
- **No real personal data** in tests, fixtures, demos or evals.

---

## Milestone 0: make production reliable (do this FIRST)

The live Cloud Run URL is returning **HTTP 500 on `/` with 0 ms latency**, right after "Starting new instance". That means the container fails to start or doesn't listen in time. Since Nov 25, Gemini calls also log `AI call failed (ClientError)` with no detail.

1. **Find the startup crash.**
   - Check the Dockerfile and entrypoint: uvicorn must bind `0.0.0.0:$PORT`.
   - Look for env vars or secrets that are read at import time, DB, Redis or Cloud SQL connections made during startup, and import errors from recent changes.
   - Reproduce locally with `docker run -e PORT=8080 ...` using production-like env.
2. **Make startup resilient.** The app must boot even if the DB, Redis or Gemini is down. Connect lazily, add retry with backoff, and add `/healthz` (liveness) and `/readyz` (readiness, which reports dependency status). Configure Cloud Run startup and liveness probes.
3. **Make Gemini errors useful.**
   - Log `e.code` and `e.message` (never the prompt).
   - Stop making AI calls for the rest of a scan after the first 401/403/404. Don't retry each finding.
   - Back off on 429.
   - Check that `GEMINI_MODEL` names a currently available model and `GEMINI_API_KEY` is wired through Secret Manager.
4. **Deploy config.** `min-instances=1` during judging, sensible CPU/memory, a startup CPU boost, and concurrency tuned.
5. Add `scripts/smoke_test.sh <url>`. It hits `/healthz`, starts a scan of `demo-app`, polls it and fetches the report. Document it in `docs/DEPLOY_GCP.md`.
6. Put the root cause and fix in `docs/INCIDENTS.md`. This is velocity evidence for the pitch.

---

## Milestone 1: new compliance packs (data, not code)

Expand the pack library so a business can pick the frameworks that apply to it.

**Research each framework from official sources before writing rules.** For every pack:
- Fill in `jurisdiction`, `version`, `source_url`, and a new **`status`** field: `in_force | upcoming | voluntary | standard`.
- Give every rule an **`effective_date`** (it drives the readiness timeline in milestone 7) and an **`applies_to`** list (e.g. `[fintech, lender]`).
- Aim for **8–12 well-built rules per pack**. Prefer rules that code, config or manifests can actually show, and add manual-checklist rules for the rest.
- Add tests for every automated rule: at least one passing and one failing fixture each.

### Update the existing packs
- **DPDP Act 2023 + DPDP Rules 2025**
  - Add the **phased effective dates**. Context to verify: the Rules were notified 13–14 Nov 2025, Rule 4 (Consent Managers) took effect in Nov 2026, and most remaining obligations (Rules 3, 5–16, 22, 23) apply from about 13 May 2027.
  - Add rules for **breach-notification readiness** (Section 8(6) + Rule 7), **consent withdrawal being as easy as giving consent**, and **Consent Manager integration readiness**.
- **IT Act 43A / SPDI, CERT-In 2022 Directions, GDPR subset, security baseline:** review them, fill gaps, and add effective dates and status.

### New India packs
1. **RBI payment data storage (April 2018 circular).** Payment system data must be stored only in India. Code-checkable through:
   - cloud regions in Terraform, k8s, env files and SDK clients (outside `asia-south1/2`, `ap-south-1/2` and so on)
   - DB and cache hostnames
   - third-party processors whose endpoints are abroad
2. **RBI Digital Lending Directions, 2025.** Chapter IV covers technology and data: collection and sharing, storage of data, privacy policy. Code-checkable through:
   - **Android manifest permissions.** Flag `READ_CONTACTS`, `READ_CALL_LOG`, `READ_SMS`, broad storage and media access, and anything else the Directions restrict. Verify the exact restriction text first.
   - data stored outside India
   - missing explicit consent before sharing data with third parties
   - no data-deletion path
3. **SEBI CSCRF (Cybersecurity and Cyber Resilience Framework).** The code- and config-checkable subset: log retention and integrity, encryption at rest and in transit, API authentication, secrets management, MFA hooks. Everything else goes in the manual checklist.
4. **IRDAI Information and Cyber Security Guidelines 2023 (amended March 2025).** Log retention (context to verify: 180 days rolling), time sync, data and log localisation in India, data classification.
5. **India AI Governance Guidelines (MeitY, Nov 2025).** These are **voluntary**: mark `status: voluntary` and use low or advisory severity. Rules: AI-use disclosure to users, human oversight or escalation path, grievance channel, logging of AI decisions.
   - Also research whether MeitY's **IT Rules amendments on synthetically generated or AI content labelling** are in force. If you can verify them, add rules for labelling AI-generated media and text. If not, list them in LEGAL_REVIEW_TODO.
6. *(Optional if time allows)* **ABDM / health data.** Only if official sources give code-relevant requirements.

### New global packs
7. **EU AI Act.** Context to verify: the Digital Omnibus pushed high-risk Annex III obligations to 2 Dec 2027, Annex I to 2 Aug 2028, and AI-content marking to about 2 Dec 2026. Code-checkable rules:
   - Art. 50 transparency: chatbots disclose they're AI, AI-generated content is marked with machine-readable metadata
   - Art. 12-style automatic event logging for AI decisions
   - human-oversight hooks
   - Use the dates as `effective_date`.
8. **OWASP Top 10 for LLM Applications.** Check whether the 2025 or the 2026 edition is current and use that one, citing the exact version. This is the **most code-checkable pack we have**:
   - prompt injection: untrusted input concatenated into system prompts with no separation
   - sensitive information disclosure: PII in prompts or responses
   - supply chain: unpinned model/SDK versions, unverified model downloads, API keys in code
   - system prompt leakage: secrets or credentials inside system prompts
   - vector/embedding weaknesses: vector queries without a tenant/user filter
   - excessive agency: LLM tools that run shell, SQL or file deletion without allowlists or confirmation
   - unbounded consumption: no `max_output_tokens`, timeout or rate limit on LLM calls
   - improper output handling: LLM output passed to `eval`, `exec`, SQL or HTML without sanitising
9. **OWASP Top 10 for Agentic Applications (Dec 2025)** plus MCP security. Rules: tool permission scoping, MCP server configs with broad filesystem or shell access, missing human-in-the-loop on destructive tools, agent memory storing PII without TTL.
10. **PCI DSS v4.0.1 (code subset).** Card numbers stored unmasked or unencrypted, CVV/CVC ever stored, card data in logs, card data sent to LLMs.
11. **HIPAA Security Rule (code subset).** PHI encryption, audit logging of PHI access, PHI sent to third-party AI without safeguards.
12. **CCPA/CPRA (code subset).** Honouring the Global Privacy Control (`Sec-GPC` header), a "Do Not Sell/Share" mechanism, a deletion path that covers every store.

### Compliance profiles (makes picking packs easy)
Add **sector presets** in the UI and in `privtrace init`. Choosing one pre-selects packs, and the user can still edit them:
- 🇮🇳 AI SaaS (India)
- Fintech lender
- Payments
- SEBI broker/advisor
- Insurtech
- Healthtech
- Selling to EU
- Selling to US

The pack picker shows status badges (In force / Upcoming / Voluntary / Standard), the next effective date, and automated vs manual rule counts.

### New detectors these packs need
**Non-Python files** (lightweight parsers, no full AST needed):
- `AndroidManifest.xml` permissions
- Terraform / k8s / docker-compose / `.env` / YAML / JSON region and host config
- MCP config files
- frontend strings for AI disclosure, done heuristically, with "needs review" as the result rather than "fail"

**LLM call analysis:**
- `max_output_tokens`, timeouts and rate limits
- system-prompt content
- tool/function definitions and their capabilities
- vector-store query filters

**Card data:** CVV/CVC field names plus Luhn-valid numbers.

**JS/TS:** if time allows, add tree-sitter-based JS/TS sink detection for logging, `fetch`/axios and LLM SDKs. Log this in Decisions if you defer it.

Update `docs/ADDING_A_PACK.md` and the pack JSON schema. Validate every pack in CI.

---

## Milestone 2: Autopilot. Find → fix → prove (the headline feature)

### 2a. Autopilot fix PRs
- A **"Fix with Autopilot"** button on a finding, a file or the top N findings, plus `privtrace autopilot --top 5`.
- **An agent loop that uses Gemini function calling,** with tools like `read_file`, `search_code`, `propose_patch` and `run_tests`. All of them are scoped to the cloned repo in a sandboxed Cloud Run Job, with no network except the Gemini API.
- Use the **pro-tier model** (from config) for planning and patching. Start from the rule's fix template and `fix_prompt_hints` when they exist.
- **Accept a patch only if** it applies cleanly, the existing tests pass, and **a deterministic re-scan shows the target rule passing with no new findings.** Otherwise retry up to N times, then give up and report why.
- **Open a PR** through a **GitHub App** with minimal permissions (contents: write on a branch, pull_requests: write). It **never auto-merges.** The PR body contains:
  - findings fixed, with before/after score
  - the diff explained in plain language
  - the rule references
  - the disclaimer and an "AI-generated, review before merging" label
- Without GitHub App credentials, fall back to producing a patch file plus the PR description as Markdown. Note it in Needs DV.

### 2b. Verify + Erasure Proof Certificate
Build (or finish) the **Verify** module. It starts the target app in docker-compose and plants a canary user with unique fake values. Then it calls the deletion endpoint and searches **every store in the data-flow map** for the canary: Postgres, pgvector, Redis, log files, file storage. The result is PASS/FAIL per store.

On PASS, generate an **Erasure Proof Certificate**, shown as an HTML/PDF page and also stored as JSON. It contains:
- repo, commit SHA, timestamp
- the stores checked and the method used
- the per-store results
- a hash of the evidence bundle

**Sign it with Cloud KMS** (an asymmetric key). Then add a public route, `/verify/<cert-id>`, where anyone can check the signature. Fall back to a local key in dev.

### Demo flow (must work end to end)
`demo-app` scan → low score → Autopilot fixes the top 3 → PR opened → CI gate goes green → Verify passes on the "fixed" branch → signed certificate.

Write `docs/DEMO_AUTOPILOT.md` with the exact steps and talking points, targeting about 2 minutes.

---

## Milestone 3: AI cost meter + model router + eval harness (criteria 2 and 3)

### Model router
- Put tasks and models in `config/models.yaml`. For example:
  - cheapest Flash-Lite-class model for bulk PII field classification
  - Flash-class for explanations and fix prompts
  - Pro-class for the Autopilot agent and complex flows
- Never hardcode model IDs. Check the current Gemini model names and availability in Google's docs.
- **Support Vertex AI in `asia-south1`** as a config option (`AI_BACKEND=vertex|gemini_api`), so customer snippets can be processed in India. Make it the recommended production setting and log the reasoning in Decisions.
- Use **context caching** for the large repeated prefix (pack rules and system instructions), and the **Batch API** for scheduled or non-interactive scans, if both are supported for the chosen models. Verify in the docs first.

### Cost meter
- Record `usage_metadata` (input, output and cached tokens) from every Gemini response, tagged with scan ID, task type and model.
- Put prices in `config/pricing.yaml` with a `source_url` and `retrieved_on` date, **taken from Google's official pricing page.** Never use prices from memory. If you can't fetch them, leave placeholders and add a Needs DV item.
- Add an **admin "AI Economics" page** showing:
  - cost per scan, in ₹ and $
  - cost per Autopilot fix
  - cost split by task and model
  - average cost per 1k lines of code
  - a projection: "N customers × M scans/month = ₹X/month"
- Write a `docs/UNIT_ECONOMICS.md` template that pulls these real numbers in, plus pricing tiers for me to finalise. Suggested structure:
  - Free: public repos, scan only
  - Startup: per repo/month, CI gate + fix prompts
  - Pro: Autopilot + Verify certificates + all packs

### Eval harness (defensible as models improve)
- `evals/`: a golden set of 5–8 small vulnerable repos with **expected findings labelled**. Cover Python FastAPI, a RAG app, an agent with tools, an Android manifest, Terraform with the wrong region, and a payments snippet.
- Metrics:
  - deterministic detection precision and recall per rule
  - Autopilot fix success rate: the rule passes after the patch and tests still pass
  - average attempts per fix
  - cost per successful fix
  - latency
- `privtrace eval --models <list>` runs the harness across configured models and writes `evals/RESULTS.md` plus a chart on the admin page.
- The pitch line: "When Gemini improves, our fix rate goes up and our detection results don't change."

---

## Milestone 4: real-user validation features (criterion 1)

- **Feedback on every finding:** 👍 Useful / 👎 False positive / 🤷 Unclear, with an optional comment. Store it per rule, and show **precision per rule** on the admin page.
- **Track feedback-driven changes.** Add `docs/FEEDBACK_LOG.md` and an admin view listing feedback → change made → commit. Seed it with the real feedback I give you later. For now, set up the structure, and add an in-app "What should we build next?" box.
- **Onboarding** that works in under 60 seconds:
  - paste a public GitHub URL, or install the GitHub App
  - pick a sector profile
  - answer the manual checklist, which you can skip and finish later
  - get the report
  - Empty states, loading progress with stage names ("Parsing… Tracing data flows… Checking 47 DPDP rules…"), and friendly error messages.
- **Report polish:** a top-level "Fix these 3 first" card, per-framework gauges, risk level, and a share link to a read-only report (expiring, no code included, redacted snippets only).
- **Dogfooding:** PrivTrace scans its own repo in CI, and the README shows the badge "Scanned by PrivTrace: score X". Fix whatever it finds.

---

## Milestone 5: Breach Blast Radius simulator

- On the data-flow map, a **"Simulate breach"** action for any store (DB, vector store, cache, logs, a third-party processor). It shows:
  - which personal data fields and categories are exposed (including children's data, financial identifiers and health data)
  - which code paths write to the store
  - which packs and rules are affected
  - the **maximum statutory penalty exposure**: amounts taken from the official DPDP penalty schedule (and other selected packs where applicable), each with its citation. Label it clearly as "maximum statutory penalty, not a prediction".
- **Auto-draft breach notices** following DPDP Section 8(6) + Rule 7:
  - (a) an intimation to the Data Protection Board
  - (b) a notice to affected Data Principals in **English, Hindi and Gujarati** (Gemini drafts, structured output)
  - Base the required fields and timelines on the verified text of Rule 7. Label everything "DRAFT — legal review required".
- **"Reduce the radius"** suggestions with a projected improvement in the exposure score. For example, encrypt a field, drop a column from the logs, add a TTL.

## Milestone 6: PrivTrace MCP server (compliance at the moment AI writes code)

- `privtrace mcp` starts an MCP server (stdio and HTTP) with these tools:
  - `scan_snippet(code, language, packs)`: fast deterministic checks on a snippet or a diff
  - `scan_repo(path, packs)`
  - `explain_rule(rule_id)`
  - `get_fix_prompt(finding_id)`
  - `list_packs()`
- Follow current MCP security guidance: read-only by default, path allowlist, no network except Gemini when it's enabled, and inputs treated as untrusted.
- Write `docs/MCP.md` with copy-paste setup for Claude Code, Cursor, Gemini CLI and Antigravity. Check the current config formats in each tool's docs.
- Demo: in an AI coding tool, ask it to "add signup with phone + PAN logging". The agent calls PrivTrace, sees the DPDP and OWASP-LLM violations, and writes compliant code instead.

## Milestone 7: readiness timeline + "Ask PrivTrace" + notice generator

- **Readiness timeline:**
  - Using each rule's `effective_date`, show a per-repo countdown, for example "DPDP full obligations: N days left". Compute it from today's date, never hardcode the number.
  - Show failed rules grouped by deadline, as a "Fix before 13 May 2027" list.
- **Ask PrivTrace:** a chat panel grounded in the scan using **Gemini function calling** over these tools: `get_flows(field)`, `get_findings(rule|file)`, `get_store_contents_summary(store)`, `get_redacted_snippet(file, lines)`.
  - Every answer cites file:line and rule IDs. If the tools don't support an answer, it says so.
  - Example questions: "Where does Aadhaar go?", "What breaks if a user withdraws consent?", "Which findings block the May 2027 deadline?"
- **Notice generator:** generate a DPDP privacy notice draft **from the actual data-flow map**. That covers the data collected, the purpose (from the manual checklist), the third parties and processors, retention, and how to withdraw consent or complain.
  - Languages: English, Hindi, Gujarati.
  - Flag any mismatch between what the code collects and what the notice says.
  - Label it "DRAFT — legal review required".

## Milestone 8: scale-ready architecture on Google Cloud (criterion 2)

Move scans off the request path, if that isn't done already:
- API on Cloud Run
- scans and Autopilot in **Cloud Run Jobs**, triggered through **Pub/Sub** or Cloud Tasks
- Cloud SQL (Postgres)
- Memorystore for queues/cache, if it's still used
- **Secret Manager** for all keys
- **Cloud KMS** for certificate signing
- **BigQuery** export of anonymised scan metrics, used for score trends and the "State of DPDP readiness" stats

Also:
- Add structured JSON logging with trace IDs and a Cloud Monitoring dashboard + uptime check (document the setup steps).
- Write `docs/ARCHITECTURE.md` with a diagram (Mermaid) and a "how this scales to 10k repos/day" section: job concurrency, per-tenant quotas, the AI cost ceiling per scan.
- Keep `docker compose up` working for local development.

## Milestone 9: go-to-market + velocity surfaces (criteria 3 and 4)

- **Public landing page** (in the frontend at `/`):
  - the problem (DPDP deadline + AI apps leaking PII), with a live countdown
  - a **free scan of a public repo**, no sign-up needed (rate-limited, public repos only)
  - a waitlist / "install GitHub App" button
  - pricing tiers (placeholders from UNIT_ECONOMICS.md)
  - founders: Dhwani Vyas, Anant Kalra, Dhwani Bhut
  - Keep analytics privacy-friendly: no third-party trackers. We're a privacy product, so we dogfood that.
- **Public `/changelog`** auto-generated from git history and milestones, plus a `/stats` page with repos scanned, findings fixed, Autopilot PRs, certificates issued and waitlist count. These are real counters from the DB.
- **Admin traction view:** signups, scans per day, activation (first scan → first fix), and a feedback summary.
- **"State of DPDP readiness" report generator.** It turns aggregate, anonymised findings across scanned public repos into a shareable page with no repo names. It's a PR and LinkedIn hook.
- **`docs/PITCH_FACTS.md`:** every number and date we might say on stage, each with its source URL and the date we checked it. Include the regulatory dates and our own metrics.
- **`docs/90_DAY_PLAN.md`:** a draft based on what's actually built. Suggested outline:
  - Month 1: GitHub Marketplace, first 50 repos
  - Month 2: JS/TS + paid pilots
  - Month 3: SOC 2/ISO control mapping, resellers (CA and law firms)
  - Plus how the $10K Google credit gets spent (Vertex AI, Cloud Run Jobs, evals)

---

## Priority if time runs short

Do them in this order: **0 → 1 (DPDP update + OWASP LLM + RBI packs first) → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9**.

Milestones 0–4 are must-haves for the finals. Every milestone has to leave the app deployable and demo-able.

## Done means

- The live URL serves reliably, `scripts/smoke_test.sh` passes against production, and there are no startup crashes.
- **At least 10 packs ship** with verified references, or are clearly flagged in LEGAL_REVIEW_TODO. Sector profiles work in the UI and CLI.
- The demo works end to end: scan → Autopilot PR → CI green → Verify PASS → **KMS-signed Erasure Proof Certificate**, publicly verifiable.
- The AI Economics page shows the real cost per scan and per fix from logged token usage. The eval harness produces `RESULTS.md` for at least 2 models.
- Feedback buttons, the Blast Radius simulator with Rule 7 drafts, the MCP server, the readiness countdown, Ask PrivTrace and the notice generator work. Or they're listed honestly in PLAN-v3.md with their current status.
- The landing page, `/changelog` and `/stats` are live. PITCH_FACTS, 90_DAY_PLAN, UNIT_ECONOMICS, ARCHITECTURE and the demo scripts are written.
- All tests pass, including new tests for every automated rule, a leak test proving no fixture PII reaches Gemini or any prompt or draft, and a no-network test for CI mode with AI disabled.

Keep code typed, clean and consistent with the existing style. If the current architecture blocks a clean design, refactor it and log why in Decisions instead of hacking around it.
