---
name: privtrace-scan
description: >
  Runs a full automated compliance scan of a codebase using PrivTrace and summarises the score, findings by severity, and what passed vs. failed vs. needs review. Use this skill whenever someone says "scan this repo", "run privtrace", "check for DPDP issues", "privacy scan", "compliance check", "run a full scan", "what's my compliance score", "scan my code for data protection", "privtrace scan", or wants a scored report with file:line evidence. Also triggers for "check for PII leaks", "run the compliance gate locally", "which rules am I failing", "GDPR scan", "HIPAA check", "PCI scan", "RBI compliance check", or any request to check a whole folder for personal-data or security issues. Automatically picks the right compliance packs based on what the user mentions (GDPR, HIPAA, PCI, RBI, OWASP LLM, etc.) and falls back to `uvx privtrace` if privtrace is not installed.
---

# PrivTrace Scan

> Findings are engineering evidence from automated code analysis. They are **not legal advice** and are not a legal verdict on compliance. Results are "passed / failed / needs review" — never "compliant" or "non-compliant".

## Step 1 — Resolve the target path

If the user didn't name a path, use the current working directory (`.`). Confirm if ambiguous.

## Step 2 — Pick packs

Default packs: **`dpdp,security`** (DPDP Act 2023 + security baseline).

Upgrade automatically when the user's context mentions:

| Keyword in context | Add pack(s) |
|---|---|
| GDPR / EU / European | `gdpr-subset` |
| HIPAA / health / patient | `hipaa-security` |
| PCI / payment card / cardholder | `pci-dss-4` |
| RBI / lending / NBFC / payment aggregator | `rbi-digital-lending` or `rbi-payment-storage` |
| LLM / AI / Gemini / ChatGPT / agent | `owasp-llm-2025` |
| OWASP agentic / multi-agent | `owasp-agentic-2026` |
| SEBI / broker | `sebi-cscrf` |
| IT Act / SPDI | `it-act-spdi` |

If context is ambiguous, ask: *"Which compliance frameworks apply? (default: dpdp,security)"*

To list all available packs: `privtrace packs list`

## Step 3 — Check if privtrace is installed

```bash
privtrace version 2>/dev/null || echo "NOT_FOUND"
```

- **Found:** use `privtrace scan …`
- **Not found:** use `uvx privtrace scan …` (no install needed, pulls latest wheel)
- If `uvx` is also unavailable: `pip install privtrace` then retry

## Step 4 — Run the scan

```bash
privtrace scan <path> \
  --packs <pack-list> \
  --no-ai \
  --out "${TMPDIR:-/tmp}/privtrace-scan.json"
# Windows: use --out "%TEMP%\privtrace-scan.json" or any writable path
```

Use `--no-ai` for speed and reproducibility. The user can add `--ai` manually if they want Gemini explanations.

Add `--packs-dir <path>` only if the user has a custom packs directory.

## Step 5 — Read and summarise the JSON

Parse the output JSON file (the path you passed to `--out`). Present:

### Score header
```
PrivTrace scan — <target>
Overall score: <overall_score>/100   Risk: <risk_level>
Packs: <packs>
```

### Per-pack scores (table)
| Framework | Score | Passed | Failed | Needs review |
|---|---|---|---|---|

### Failed findings — grouped by severity
For each `severity` group (critical → high → medium → low), list findings where `status == "failed"`:

```
[RULE-ID] SEVERITY
  <title>
  <file>:<line> — <detail>
  Fix: <remediation from results[].remediation, one sentence>
```

Show at most 20 findings. If there are more, say "… and N more. Run with --out report.html for the full list."

### Needs-review items
List rules where `status == "needs_review"`. Show the `question` field when non-empty; otherwise show the `message` field. These are checklist items that need a human answer, not automated failures.

### What passed
Briefly list passed rule IDs (comma-separated) so the user knows what was checked.

### Footer
```
AI fix prompts: `privtrace prompt <RULE-ID>` or `privtrace prompt --all --top 10`
Full report:   `privtrace scan <path> --packs <list> --out report.html`
```

---

## Telling the user about results

- Use "failed" / "passed" / "needs review" — never "compliant" or "non-compliant".
- For failed findings: state the **specific file and line**, why it matters (one sentence), and the fix.
- For needs-review: explain that these are checklist items requiring a human decision, not automated.
- End with the disclaimer: *"These are engineering findings, not legal advice."*

---

## If the scan errors (exit code 2)

- Check whether the path exists
- Run `privtrace packs list` to confirm packs are found
- Try `privtrace packs validate` to catch pack schema issues
- If `PRIVTRACE_PACKS_DIR` is unset and packs aren't found, suggest: `pip install privtrace` to get the bundled packs
