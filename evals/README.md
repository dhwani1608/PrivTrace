# Eval harness

`evals/repos/*` are small, deliberately vulnerable repositories (plus one clean control). Each has an
`expected.yaml` with labels written from the fixture's **intent**:
- `expect_failed`: rules that must fail;
- `expect_not_failed`: rules that must not fail (precision);
- `expect_review`: rules that should come out as `needs_review`.

The fixtures cover a FastAPI service with personal-data leaks, a RAG app, an agent with tools and MCP
configs, an Android lending app with Terraform, a payments service on foreign infrastructure, card
data handling, and a clean control. They contain no real personal data: only fake values and the
card networks' published test numbers.

```bash
privtrace eval                                         # detection + templates-only Autopilot
AI_BACKEND=vertex privtrace eval --gcloud-token \
  --models templates,gemini-3.5-flash,gemini-3.1-pro-preview@global
privtrace economics-doc                                # refresh docs/UNIT_ECONOMICS.md
```

Results: `evals/RESULTS.md` (human-readable) and `evals/results.json` (latest run plus history; shown
on the admin **Evals** tab). Detection numbers are deterministic. Autopilot rows are per model, so
they move when models improve.
