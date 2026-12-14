# JSON output schema

`privtrace scan <path> --out report.json` writes the full `ScanResult` as JSON.
`privtrace ci … --report-json full.json` writes the same type (includes fix prompts).
`privtrace ci … --json ci.json` writes the lighter `CiReport` (no code or prompts; safe to archive).

The schema is stable from v3. Breaking changes will bump the minor version and be announced.

## Top-level fields

| Field | Type | Description |
|---|---|---|
| `scan_id` | string (UUID) | Unique id for this scan run |
| `created_at` | ISO-8601 datetime | When the scan ran (UTC) |
| `target` | string | Absolute path of the scanned folder |
| `packs` | string[] | Pack ids that were active, e.g. `["dpdp-2023", "security-baseline"]` |
| `overall_score` | number \| null | 0–100 weighted score; null if no rules could be assessed |
| `risk_level` | `"low"` \| `"medium"` \| `"high"` \| `"critical"` | Derived from score |
| `pack_scores` | PackScore[] | Per-pack score breakdown |
| `results` | RuleResult[] | One entry per rule per active pack |
| `findings` | Finding[] | Flat list of failed / needs-review locations (the actionable list) |
| `summary` | ScanSummary | File, model and flow counts |
| `data_flow` | object | Raw taint-flow data (internal; shape may change) |
| `manual_answers` | object | `{rule_id: "yes"|"no"|"not_sure"}` passed to this scan |
| `ai_used` | boolean | Whether AI enrichment ran |
| `ai_model` | string \| null | Model that generated enrichments |
| `diff` | object \| null | Comparison with the baseline scan, if one was provided |
| `findings` | Finding[] | Flat list (see below) |
| `file_prompts` | object | `{relative_path: prompt_text}` — one copy-paste AI fix prompt per file |
| `fix_all_prompt` | string \| null | Batch prompt for all top findings |
| `suppressions` | object[] | Active, unused, expired and invalid `# privtrace-ignore` comments |
| `disabled_rules` | object[] | Rules turned off by `.privtrace.yml` |
| `scoring_formula` | string | Human-readable description of the weighting used |
| `disclaimer` | string | Standard legal disclaimer |

## PackScore

| Field | Type | Description |
|---|---|---|
| `pack_id` | string | e.g. `"dpdp-2023"` |
| `name` | string | Full pack name |
| `short_name` | string | Abbreviated name for display |
| `score` | number \| null | 0–100 |
| `passed` | int | Rules that passed |
| `failed` | int | Rules that failed |
| `needs_review` | int | Manual rules without a definitive answer |
| `not_assessable` | int | Rules skipped (not applicable / no code to analyse) |
| `coverage` | Coverage | Rule count breakdown |

## RuleResult

| Field | Type | Description |
|---|---|---|
| `pack_id` | string | |
| `rule_id` | string | e.g. `"DPDP-SEC-02"` |
| `title` | string | Short rule title |
| `status` | `"passed"` \| `"failed"` \| `"needs_review"` \| `"not_assessable"` | |
| `severity` | `"critical"` \| `"high"` \| `"medium"` \| `"low"` | |
| `check_type` | `"automated"` \| `"hybrid"` \| `"manual"` | |
| `reference` | string | Legal citation, e.g. `"DPDP s.8(5)"` |
| `reference_verified` | boolean | Whether the citation was manually verified |
| `source_url` | string | Link to the official source |
| `why_it_matters` | string | Plain-English explanation |
| `remediation` | string | How to fix it |
| `message` | string | Scanner-generated description of the finding |
| `evidence` | Evidence[] | Code locations that triggered the rule |
| `question` | string \| null | Checklist question for manual rules |
| `manual_answer` | `"yes"` \| `"no"` \| `"not_sure"` \| null | Provided answer |
| `fix_diff` | string \| null | Deterministic diff template (no AI) |
| `fix_prompt` | string \| null | Copy-paste AI fix prompt (redacted) |
| `ai` | AIEnrichment \| null | Optional AI explanation and suggested diff |
| `tags` | string[] | Classification tags |

## Evidence

| Field | Type | Description |
|---|---|---|
| `file` | string | Repo-relative path, e.g. `"app/main.py"` |
| `line` | int | 1-based line number |
| `snippet` | string | Redacted source line (identifiers replaced with `[REDACTED:…]`) |
| `detail` | string | Human-readable description of why this location was flagged |
| `confidence` | number \| null | 0–1 confidence score for AI-classified evidence |

## Finding

The `findings` array is the actionable flat list. Each entry is one failed or needs-review rule at one code location.

| Field | Type | Description |
|---|---|---|
| `id` | string | First 10 hex chars of the fingerprint — use with `privtrace prompt <id>` |
| `fingerprint` | string | 16-hex-char stable fingerprint (see docs/CI_INTEGRATION.md) |
| `pack_id` | string | |
| `rule_id` | string | |
| `title` | string | |
| `severity` | string | `"critical"` \| `"high"` \| `"medium"` \| `"low"` |
| `status` | string | `"failed"` \| `"needs_review"` |
| `file` | string | Repo-relative path |
| `line` | int | 1-based line number |
| `function` | string | Innermost enclosing function or `"<module>"` |
| `snippet` | string | Redacted source line |
| `detail` | string | Why this location was flagged |
| `fix_prompt` | string \| null | Copy-paste AI fix prompt |

## ScanSummary

| Field | Type | Description |
|---|---|---|
| `files_scanned` | int | Total files analysed |
| `python_files` | int | Python files specifically |
| `models_with_pii` | int | Pydantic/dataclass models with PII fields |
| `pii_sinks` | int | Distinct sink types that received personal data |
| `risky_flows` | int | Personal-data-to-sink taint flows found |
| `lines_of_code` | int | Approximate LOC |
| `duration_ms` | int | Wall-clock scan time in milliseconds |

## Example (minimal)

```json
{
  "scan_id": "a1b2c3d4-...",
  "created_at": "2026-12-14T10:00:00Z",
  "target": "/home/user/my-app",
  "packs": ["dpdp-2023", "security-baseline"],
  "overall_score": 42.0,
  "risk_level": "high",
  "pack_scores": [
    {
      "pack_id": "dpdp-2023",
      "name": "DPDP Act 2023",
      "short_name": "DPDP",
      "score": 38.0,
      "passed": 4,
      "failed": 3,
      "needs_review": 2,
      "not_assessable": 1,
      "coverage": {"total": 10, "automated_checked": 7, "manual_answered": 2, "not_assessable": 1}
    }
  ],
  "results": [
    {
      "pack_id": "dpdp-2023",
      "rule_id": "DPDP-SEC-02",
      "title": "Personal data in logs",
      "status": "failed",
      "severity": "high",
      "check_type": "automated",
      "reference": "DPDP s.8(5)",
      "reference_verified": true,
      "source_url": "https://www.meity.gov.in/...",
      "why_it_matters": "Logging personal data creates breach risk and violates the DPDP Act.",
      "remediation": "Log user IDs or hashed values, not personal fields.",
      "message": "Personal data flows to logs via app/main.py",
      "evidence": [
        {"file": "app/main.py", "line": 17, "snippet": "log.info('signup [REDACTED:email]')", "detail": "email flows to logger.info"}
      ],
      "fix_diff": null,
      "fix_prompt": "Fix DPDP-SEC-02 in app/main.py …",
      "ai": null,
      "tags": ["pii", "logs"]
    }
  ],
  "findings": [
    {
      "id": "3f2a9c1b0d",
      "fingerprint": "3f2a9c1b0d4e5f6a",
      "pack_id": "dpdp-2023",
      "rule_id": "DPDP-SEC-02",
      "title": "Personal data in logs",
      "severity": "high",
      "status": "failed",
      "file": "app/main.py",
      "line": 17,
      "function": "signup",
      "snippet": "log.info('signup [REDACTED:email]')",
      "detail": "email flows to logger.info",
      "fix_prompt": "Fix DPDP-SEC-02 in app/main.py …"
    }
  ],
  "summary": {"files_scanned": 5, "python_files": 4, "models_with_pii": 1, "pii_sinks": 2, "risky_flows": 3, "lines_of_code": 410, "duration_ms": 1240},
  "ai_used": false,
  "ai_model": null,
  "diff": null,
  "disclaimer": "PrivTrace findings are engineering evidence … not legal advice."
}
```

## Machine-readable usage

```bash
# Score only
privtrace scan . --packs dpdp,security --out /tmp/r.json --no-ai
python -c "import json,sys; d=json.load(open('/tmp/r.json')); print(d['overall_score'])"

# All failed findings
jq '.findings[] | select(.status=="failed") | {rule_id,file,line,severity}' /tmp/r.json

# CI: fail if score < 70
privtrace scan . --packs dpdp,security --no-ai --fail-under 70
```
