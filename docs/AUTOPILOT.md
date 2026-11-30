# Autopilot: find → fix → prove

Autopilot turns failing findings into a reviewed pull request. It never decides on its own that a
fix is good. A patch is kept only when PrivTrace's **deterministic** scanner says so.

```
privtrace autopilot ./repo --top 3                    # patch + PR_BODY.md in ./privtrace-autopilot
privtrace autopilot ./repo --top 3 --apply            # also write the accepted changes to the repo
privtrace autopilot ./repo --rule DPDP-SEC-02         # one rule
privtrace autopilot ./repo --pr https://github.com/acme/app   # open a PR via the GitHub App
privtrace autopilot ./repo --no-ai                    # templates only (no Gemini)
```

In the UI, the report has a **Fix top 3 with Autopilot** button and each failing finding has
**Fix with Autopilot**. This works for GitHub scans. Uploaded ZIPs are deleted after the scan, so
for those, run the CLI locally.

## How it works

1. **Sandbox.** The repository is copied to a temporary directory (`autopilot/sandbox.py`) and
   deleted afterwards. Every tool the agent can call is scoped to that copy:
   - `read_file` returns at most 120 lines, with identifiers redacted.
   - `search_code` returns at most 30 hits, redacted.
   - `propose_patch` takes search/replace blocks matched against the redacted view and applies
     them line by line to the real file. Patches containing `[REDACTED…]` are refused, and paths
     outside the repo are refused.
   - `run_tests` runs the repo's tests with a timeout and an environment scrubbed of keys, tokens
     and proxies.
2. **Targets.** Failed, code-evidenced rules are grouped by detector, because one fix can clear
   the same problem in several packs (e.g. `DPDP-SEC-02` + `LLM02-PII-02`). Groups are ranked by
   severity, and the top N are processed. Each group is re-read from the latest re-scan, so
   earlier patches never leave it with stale line numbers.
3. **Strategy.**
   - First, the rule's deterministic fix template (`report/fixes.py`). It adds `redact_pii()` /
     `hash_password()` helpers when the template needs them.
   - Then the **Gemini agent** (`autopilot/agent.py`), up to `max_attempts`. It uses function
     calling with automatic calling disabled, the model from `config/models.yaml → tasks.autopilot`
     (pro tier), and the rule's `fix_prompt_hints` plus the template diff as a starting point.
     After a rejected attempt, the rejection reason is fed back to it.
4. **Acceptance (deterministic).** A patch is kept only when all of these hold:
   - it compiles;
   - the existing tests still pass (or no test suite exists);
   - a re-scan shows **every rule in the group `passed`**;
   - **no new finding** appears elsewhere (compared by fingerprint).

   Otherwise the sandbox is rolled back. After the attempts run out, the group is reported as
   "needs a human", with the reason.
5. **Output.**
   - With a GitHub App: a branch `privtrace/autopilot-<id>`, one commit, and a PR labelled
     `privtrace-autopilot` / `ai-generated: review before merging`. **It never merges.**
   - Without one: `autopilot.patch` and `PR_BODY.md`.

   The PR body lists the findings fixed, the before/after score, a plain-language explanation,
   the rule references and the disclaimer.

The model only ever sees redacted, windowed code. `tests/test_autopilot.py` asserts that no
fixture identifier reaches the model.

## GitHub App setup (Needs DV)

1. GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App**.
   - Name: *PrivTrace Autopilot*. Homepage: the Cloud Run URL. Webhook: off.
   - Repository permissions: **Contents: Read & write**, **Pull requests: Read & write**,
     Metadata: Read. Nothing else.
2. Generate a private key and note the App ID.
3. Store both in Secret Manager and expose them to the service and the job:
   ```bash
   gcloud secrets create github-app-key --data-file=privtrace-autopilot.private-key.pem
   gcloud run services update privtrace --region asia-south1 \
     --update-env-vars PRIVTRACE_GITHUB_APP_ID=<id> \
     --update-secrets PRIVTRACE_GITHUB_APP_PRIVATE_KEY=github-app-key:latest
   ```
4. Install the app on the demo repository (for example `acme-chatbot-demo`).

## Running Autopilot as a Cloud Run Job (sandboxed)

Same image, separate container per run:

```bash
gcloud run jobs create privtrace-autopilot --image $IMG --region asia-south1 \
  --command python --args=-m,privtrace.autopilot.job \
  --set-secrets DATABASE_URL=privtrace-database-url:latest,PRIVTRACE_GITHUB_APP_PRIVATE_KEY=github-app-key:latest \
  --set-env-vars AI_BACKEND=vertex,PRIVTRACE_GITHUB_APP_ID=<id> \
  --task-timeout 1800 --max-retries 0 --memory 2Gi --cpu 2 \
  --network default --subnet default --vpc-egress all-traffic
# execute: gcloud run jobs execute privtrace-autopilot --update-env-vars AUTOPILOT_RUN_ID=<id>,AUTOPILOT_TOP=3
```

**Egress lock-down:** route all job traffic through the VPC (`--vpc-egress all-traffic`). Then
add a firewall rule that denies all egress except Private Google Access ranges
(`private.googleapis.com` 199.36.153.8/30), plus github.com for the clone and PR. Customer test
suites then cannot reach the internet. Milestone 8 wires the API to start this job instead of
running Autopilot in-process (`docs/ARCHITECTURE.md`).
