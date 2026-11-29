# Incidents

Blameless write-ups: what broke, how we found it, what we changed so it can't recur.

## 2026-11-25 → 2026-11-29: live URL returns HTTP 500/503; Gemini calls fail

**Impact.** `https://privtrace-836138728232.asia-south1.run.app` returned HTTP 500 on `/` with 0 ms
latency right after "Starting new instance", later 503 "service not available yet". Before that,
from 2026-11-25, every Gemini call in a scan was logged only as `AI call failed (ClientError)`.
Scans still completed, but without AI explanations.

**Detection.** Reported manually. There was no uptime check and no readiness endpoint.

**Investigation.**
1. Suspected a startup crash: a 0 ms 500 usually means the container never listened. We checked the
   `Dockerfile` CMD (uvicorn binds `0.0.0.0:${PORT}`), import-time side effects (none: the DB engine
   was already created lazily) and the startup probe (TCP on 8080, 240 s).
2. Cloud Logging for the service showed the real cause on every failed request:
   `ERROR 500 0s  The request failed because billing is disabled for this project.`
   Cloud Run refused the request before the container was reached, so the app never ran.
3. Calling Gemini directly with the same key gave
   `ClientError 403: Your billing account has an outstanding balance.`
   The app logged only the exception class, so this was invisible in production logs, and it retried
   the same doomed call for every finding (8 failures in one second for one scan).

**Root cause.** The billing account behind project `privtrace` had an outstanding balance. That
disabled billing for Cloud Run and blocked the Gemini API key (403). This was not a code defect, but
two code gaps hid it: AI errors were logged without code or message, and there was no readiness
signal to show what was wrong.

**Fix.**
- *Billing (owner action, Needs DV):* settle the balance; Cloud Run recovers without a redeploy.
- *Gemini errors are now useful* (`ai/gateway.py`): logs `code=` and a redacted `message=` (never the
  prompt). After the first 400/401/403/404 the gateway stops calling Gemini for the rest of the scan
  and records why in `ScanResult.ai_error`. On 429/5xx it backs off (1 s, 2 s) before giving up.
- *Probes:* `/healthz` (liveness, no I/O) and `/readyz` (database, packs, last AI error). Public
  aliases are `/live` and `/ready`, because Cloud Run's front end reserves some paths ending in "z".
- *Startup:* the database engine is created on first use with retry and backoff, and a failure is
  not cached. The process always starts listening first. `exec uvicorn` runs as PID 1, so SIGTERM
  shuts it down cleanly.
- *Deploy config* (`deploy/cloudrun-service.yaml` + `scripts/deploy_cloudrun.sh`): HTTP startup and
  liveness probes, `minScale=1` during judging, 2 vCPU / 2 GiB, startup CPU boost, concurrency 20.
- *Verification:* `scripts/smoke_test.sh <url>` runs liveness → readiness → UI → scan demo-app →
  poll → report + disclaimer. The setup steps for a Cloud Monitoring uptime check on `/ready` are in
  `docs/DEPLOY_GCP.md`.

**Time to diagnose** once we had log access: about 10 minutes. Without the billing line in the logs,
the "0 ms 500" symptom looked exactly like a container crash. Lesson: read the platform's request log
before debugging the app.
