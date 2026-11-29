# Demo: Autopilot → green CI → Verify → signed certificate (about 2 minutes)

The demo runs entirely offline: fix templates need no Gemini. With Gemini available, the agent
also takes on findings that have no template.

## Before you go on stage (5 minutes)

```bash
docker compose -f demo/docker-compose.yml up -d --build fixed-db fixed-redis demo-app-fixed   # Verify target
cd backend && pip install -e ".[dev]" && cd ..
# optional, to show the public verify page:
PRIVTRACE_CI_TOKEN=demo-token uvicorn privtrace.api.main:app --port 8010 --app-dir backend &
```

Dry run once: `NO_AI=1 scripts/demo_autopilot.sh`. All artefacts land in `demo-autopilot-output/`.

## Script

| Time | Do | Say |
|---|---|---|
| 0:00 | Show `demo-app/app/main.py` (logs the request body, sends prompts with PAN/phone to Gemini, stores passwords in plain text, delete endpoint skips Redis and pgvector). | "A typical AI SaaS signup flow. It works, and it leaks." |
| 0:15 | `scripts/demo_autopilot.sh`: step 1 scans it. | "DPDP plus the security baseline: score **6 out of 100**, risk Critical. Every finding is a file and line, with the law it maps to." |
| 0:35 | Step 2: Autopilot. The table fills in: `DPDP-SEC-01` fixed, `DPDP-SEC-03` fixed, `DPDP-ERA-01` fixed. | "Autopilot takes the top three. It patches a sandboxed copy, then *proves* each fix: the deterministic scanner re-runs, the rule must pass, nothing new may appear, and tests must still pass. Anything that doesn't prove out is rolled back." |
| 0:55 | Open `demo-autopilot-output/autopilot/PR_BODY.md` (or the real PR if the GitHub App is installed). | "This becomes a pull request: what was fixed, score **6 → 57**, the legal references, and a clear 'AI-generated, review before merging'. Autopilot never merges." |
| 1:15 | Step 3: the CI gate turns green. | "Same engine in CI: zero new findings, nine fixed. The gate is deterministic, so Gemini can never flip a result." |
| 1:30 | Step 4: Verify runs against `demo-app-fixed` in Docker: signup with a canary user, chat, delete, then search Postgres (incl. pgvector), Redis and the logs. All PASS. | "Static analysis says the delete path covers every store. Verify *proves* it at runtime." |
| 1:45 | Open `demo-autopilot-output/erasure-certificate.html` (or `/verify/<id>` on the server). | "The result is an **Erasure Proof Certificate**: commit, stores, method and evidence hash, signed with Cloud KMS. Anyone can verify the signature, e.g. an auditor or an enterprise customer's security review." |
| 2:00 | — | "Find, fix, prove. In two minutes, on Google Cloud." |

## Talking points if asked

- **"What if the AI writes a bad fix?"** It gets rejected. Acceptance is the deterministic
  re-scan plus tests, never the model's own opinion. The run we just did needed no AI at all;
  Gemini handles the long tail where no template applies.
- **"Do you send our code to Gemini?"** Only redacted snippets of at most 120 lines that the agent
  explicitly reads. Identifiers are replaced before anything leaves, and patches can't reintroduce
  them. With `AI_BACKEND=vertex`, processing stays in `asia-south1`.
- **"Is the certificate legal proof?"** It's engineering evidence that a specific test passed at a
  specific commit. It's signed and reproducible, and it is explicitly not a legal determination.

## Real pull request (optional)

Set `PRIVTRACE_GITHUB_APP_ID` and `PRIVTRACE_GITHUB_APP_PRIVATE_KEY`, install the app on the
demo repo, then run:
`PR_REPO=https://github.com/dhwani1608/acme-chatbot-demo scripts/demo_autopilot.sh`.
The PR's own CI runs the PrivTrace action, so the gate turns green on GitHub. Setup is in
`docs/AUTOPILOT.md`.
