# Architecture

PrivTrace has one scan pipeline (`run_scan()`). The CLI, the CI action, the MCP server, the API and
the Cloud Run Jobs all call it. Pass/fail is always deterministic; Gemini explains, drafts, answers
and patches, but never decides a result.

## Google Cloud deployment

```mermaid
flowchart LR
  U[Browser / GitHub Action / MCP client] -->|HTTPS| API["Cloud Run service: privtrace<br/>FastAPI + React UI<br/>asia-south1, min 1 instance"]
  API -->|"publish {kind,id}"| PS[(Pub/Sub<br/>privtrace-dispatch)]
  PS -->|"push + OIDC"| API
  API -->|Run Admin API| J1["Cloud Run Job<br/>privtrace-scan"]
  API -->|Run Admin API| J2["Cloud Run Job<br/>privtrace-autopilot<br/>VPC egress locked"]
  PS -. after 5 failures .-> DLQ[(dead-letter topic)]
  API -->|ZIP uploads| GCS[(Cloud Storage<br/>uploads/ · 1-day TTL)]
  GCS --> J1
  J1 & J2 & API --> SQL[(Cloud SQL Postgres<br/>scans · usage · feedback · certificates)]
  J1 & J2 & API -->|redacted snippets only| V["Vertex AI Gemini<br/>asia-south1"]
  J2 -->|PR, never merges| GH[GitHub App]
  API -->|asymmetricSign| KMS["Cloud KMS<br/>EC P-256 HSM key"]
  J1 -->|anonymised rows| BQ[(BigQuery<br/>privtrace_metrics)]
  SM[Secret Manager] -.-> API & J1 & J2
  API & J1 & J2 -->|JSON logs + trace ids| LOG[Cloud Logging / Monitoring<br/>dashboard + uptime on /ready]
```

| Concern | Where | Notes |
|---|---|---|
| API + UI | Cloud Run service `privtrace` | Stateless. `/healthz` liveness, `/ready` readiness. Startup CPU boost; `minScale=1` while judging. |
| Work off the request path | Cloud Run Jobs `privtrace-scan`, `privtrace-autopilot` | `PRIVTRACE_DISPATCH=jobs` (direct Run Admin API) or `pubsub` (Pub/Sub push → job, retries + dead letter). `inline` stays the default for local and docker compose. Entry point: `python -m privtrace.jobs_entry`. |
| Customer code | Job container temp dir, or GCS `uploads/` | Cloned or downloaded at job start and deleted at the end. Uploads have a 1-day lifecycle rule and are deleted as soon as they are read. Only the redacted result is stored. |
| Database | Cloud SQL Postgres (SQLite locally) | `DATABASE_URL` from Secret Manager. The engine is created lazily, with retry. |
| AI | Vertex AI, `asia-south1` | `config/models.yaml`: cheapest model per task; the pro tier is opt-in on `global`. Usage and cost are logged per call. |
| Certificates | Cloud KMS HSM key | ECDSA P-256 over canonical JSON; anyone can verify the signature at `/verify/<id>`. |
| Analytics | BigQuery `privtrace_metrics.scan_metrics` | Anonymised rows: salted hash, day, size bucket, scores, rule statuses. Feeds score trends and the "State of DPDP readiness" report. |
| Secrets | Secret Manager | Gemini key (if used), DB URL, CI token, admin token, GitHub App key. |
| Observability | Cloud Logging + Monitoring | JSON logs with `logging.googleapis.com/trace`; `deploy/monitoring-dashboard.json`; uptime check on `/ready`. |
| Cache / queue | Memorystore | Not used: Pub/Sub is the queue and nothing needs a shared cache yet. Redis remains only as a store to *scan* and *verify* in demo apps. |

Setup: `deploy/setup_scale.sh` (jobs, Pub/Sub, bucket, BigQuery, dashboard, uptime). Service spec:
`deploy/cloudrun-service.yaml`. KMS, Cloud SQL and secrets: `docs/DEPLOY_GCP.md`.

Local development is unchanged: `docker compose up` runs the API and UI with Postgres + pgvector
and Redis, with dispatch `inline`.

## Pipeline (inside one scan)

1. **Fetch:** shallow clone or ZIP extract into a temp workspace (always deleted).
2. **Parse + detect:** Python AST, plus language-agnostic text detectors (Android manifests,
   Terraform/k8s/compose/.env regions, MCP configs, frontend disclosures, dependency pins).
3. **Flow:** taint tracking from personal-data fields to sinks (DB, logs, LLM, vector store, cache,
   HTTP, analytics), which builds the data-flow map.
4. **Rules:** packs are YAML data (16 packs, 166 rules); checks are registered functions.
5. **Policy:** `.privtrace.yml` scope, suppressions with reasons, severity overrides.
6. **Fixes + prompts:** deterministic templates; redacted copy-paste prompts.
7. **AI (optional):** classification and explanations via the redacting gateway. A circuit
   breaker on 401/403/404 and backoff on 429 keep failures from cascading.
8. **Score + report:** JSON, HTML, PDF, SARIF, PR comment.

## How this scales to 10,000 repos/day

**Load.** 10k scans/day ≈ 7 per minute on average. Plan for 10× bursts (CI on Monday mornings), so
about 70 per minute at peak. A median scan takes 5–30 s of CPU (AST + rules). The cost sits in
the jobs, not the API.

- **Job concurrency.** Each scan is its own Cloud Run Job execution (2 vCPU, 2 GiB, 30 min cap).
  Cloud Run runs executions in parallel up to the regional job quota. 70/min × 30 s average ≈ 35
  concurrent executions, well inside default quotas, and we request an increase to 200 before launch.
  Pub/Sub absorbs bursts: if the Jobs API throttles, the push gets a 5xx and Pub/Sub retries with
  backoff, and poison messages land in the dead-letter topic after 5 attempts.
- **API.** Stateless and fast, since it only enqueues and serves results. Concurrency is 20 per
  instance, max instances scale with traffic, and polling endpoints are cheap reads.
- **Database.** Writes per scan: one status row, one result row, usage rows and one metrics row,
  about 12/min at peak, which is trivial for Cloud SQL. Reports are fetched by primary key. When
  history grows, old `result_json` rows move to GCS (JSON, 90-day retention) and Postgres keeps the
  index.
- **Per-tenant quotas.** Each installation or token gets a scans/hour and Autopilot runs/day budget
  (enforced at enqueue with a counter row per tenant per hour). The free public-repo scan on the
  landing page is rate-limited per IP and public repos only. CI runs AI off by default, so CI volume
  costs no AI money.
- **AI cost ceiling per scan.** At most one classification call plus 8 explanations (one per detector
  group) with `max_output_tokens` caps. Measured: about $0.0015 per scan on gemini-3.5-flash-lite
  (`evals/RESULTS.md`), so 10k scans/day ≈ **$15/day** of Gemini. Autopilot is capped at 3 attempts ×
  12 steps per target and 10 targets per run, and the gateway enforces a per-scan call budget
  (`max_calls`). Scheduled scans use the Batch API at half price. Templates handle about half of
  fixes at zero AI cost.
- **Failure isolation.** A hung or crashing scan kills only its own job container. AI outages degrade
  to "no explanations" and never fail a scan. The deterministic gate never depends on AI.

## Security invariants (tested)

- AI output cannot change a rule status (`AIEnrichment` has no status; the scan asserts it).
- Every Gemini payload is redacted, and `contains_unredacted_pii` must be false (leak tests across
  scans, Autopilot, Ask PrivTrace and notice drafting).
- No network in CI mode with AI disabled (socket-level test). The MCP tools never use the network.
- Customer code is not persisted: workspaces and sandboxes are deleted, uploads are deleted after
  reading, and share links strip prompts and diffs.
