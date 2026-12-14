---
name: privtrace-fix
description: >
  Fixes privacy and security findings in a codebase, one rule at a time, with minimal surgical diffs — then re-scans to confirm the score improved. Use this skill whenever someone says "fix the privtrace findings", "fix DPDP issues", "apply the fixes", "resolve the privacy scan results", "fix the failed rules", "make this code DPDP compliant", "fix PII in logs", "add consent checks", "fix the deletion path", "add TTL to cache", "remove hardcoded secrets", "fix the security findings", or any request to actually patch code after a privacy or security scan. Also triggers for "autopilot", "auto-fix compliance", "patch the scan results". Works from an existing scan JSON or runs a fresh scan first. Never modifies files outside the repo root; asks before any structural refactor.
---

# PrivTrace Fix

> Fixes are engineering changes informed by code analysis. They are **not legal advice**. Have a qualified professional review the resulting system against your DPDP obligations before claiming compliance.

## Workflow overview

```
1. Get findings  →  2. Plan fixes  →  3. Apply one rule at a time
→  4. Re-scan  →  5. Report before/after score
```

---

## Step 1 — Get findings

**If the user provided a scan JSON** (from `privtrace scan --out report.json`), read it directly.

**Otherwise**, run a fresh scan first using the `privtrace-scan` skill (or run inline):
```bash
privtrace scan <path> --packs dpdp,security --no-ai \
  --out "${TMPDIR:-/tmp}/privtrace-before.json"
# Windows: --out "%TEMP%\privtrace-before.json"
```
Record `overall_score` as `SCORE_BEFORE`.

---

## Step 2 — Triage and prioritise

From `results[]` where `status == "failed"`, sort by severity:
`critical → high → medium → low`

Use `findings[]` for the per-location details (file, line, snippet) once you know which rules to fix.

Skip rules where `status == "needs_review"` (checklist items) unless the user has explicitly said to handle them too.

**Ask before proceeding if:**
- More than 15 unique failing rules (offer to fix top N by severity)
- Any fix would touch more than 3 files at once (structural refactor)
- The fix requires a database migration

Present the fix plan: *"I'll fix these N rules in this order: [list]. OK to proceed?"*

---

## Step 3 — Fix rules one at a time

For each rule, in severity order:

### Look up the fix
Use the `remediation` field from `results[]` for the rule, plus these patterns:

**`DPDP-SEC-02` / `SECB-LOG-01` — PII in logs**
- Replace `log.info("... %s", user.email)` → `log.info("... user_id=%s", user.id)`
- Remove `model_dump()` / `request.body()` from log calls
- Add a redacting log filter if one doesn't exist:
  ```python
  # Add to logging setup
  import logging, re
  class RedactingFilter(logging.Filter):
      _PII = re.compile(r'\b(\d{10,12}|[A-Z]{5}\d{4}[A-Z]|[\w.+-]+@[\w-]+\.\w+)\b')
      def filter(self, record):
          record.msg = self._PII.sub('[REDACTED]', str(record.msg))
          return True
  logging.getLogger().addFilter(RedactingFilter())
  ```

**`DPDP-SEC-01` / `SECB-LLM-01` — PII to LLM**
- Extract a `redact_pii(text)` helper that strips/replaces personal fields
- Apply it to every variable that feeds into the prompt string, before the string is built
- Never pass `user.model_dump()` or raw request fields to a prompt

**`DPDP-RET-01` — Cache without TTL**
- Add `ex=86400` (24h) or the appropriate retention period to every `redis.set(` / `cache.set(` that holds personal data
- Use `setex` or the `ex=` kwarg

**`DPDP-ERA-01` — Erasure gap**
- Find the delete handler (route named `delete_user`, `erase_account`, etc.)
- Add deletions for every store that received PII: Redis `delete(f"profile:{user_id}")`, pgvector `DELETE FROM embeddings WHERE user_id = :id`, etc.
- Keep the fix inside the same handler / enqueue a cleanup job

**`DPDP-CON-01` — Missing consent**
- Add consent fields to the user/signup model: `consent_given: bool`, `consent_purpose: str`, `consented_at: datetime`, `notice_version: str`
- Populate them at the collection endpoint

**`SECB-SECRET-01` — Hardcoded secrets**
- Move the value to an environment variable: `os.environ["KEY_NAME"]` or `settings.KEY_NAME`
- Add `KEY_NAME=` to `.env.example`
- Do **not** commit any real value

**`SECB-INJ-01` — SQL injection**
- Replace string-formatted SQL with parameterised queries:
  ```python
  # Before
  db.execute(f"SELECT * FROM users WHERE id = {user_id}")
  # After
  db.execute("SELECT * FROM users WHERE id = :id", {"id": user_id})
  ```

**`SECB-PWD-01` / `DPDP-SEC-03` — Weak password storage**
- Add `passlib` or `argon2-cffi` dependency
- Replace plaintext / MD5 hash with `CryptContext(schemes=["argon2"])` or `bcrypt.hashpw`

**`SECB-CFG-01` — Debug mode**
- Replace `DEBUG=True` → `DEBUG=os.getenv("DEBUG", "false").lower() == "true"`

**`SECB-CFG-02` — CORS wildcard**
- Replace `allow_origins=["*"]` with the explicit list of frontend origins

### Apply the fix
Make the **smallest diff** that resolves the finding. Do not refactor surrounding code, rename variables, or add abstractions beyond what the fix requires. Touch only the files the finding points to.

### Confirm the fix
After editing, re-read the changed lines and confirm the pattern that caused the failure is gone.

---

## Step 4 — Re-scan

After all fixes are applied:

```bash
privtrace scan <path> --packs <same-packs> --no-ai \
  --out "${TMPDIR:-/tmp}/privtrace-after.json"
# Windows: --out "%TEMP%\privtrace-after.json"
```

---

## Step 5 — Report

```
Before:  <SCORE_BEFORE>/100  (<risk_before>)
After:   <SCORE_AFTER>/100   (<risk_after>)
Change:  +N points

Fixed rules (<N>):
  ✓ DPDP-SEC-02  PII in logs
  ✓ SECB-SECRET-01  Hardcoded API key
  ...

Still failing (<N>):
  ✗ DPDP-ERA-01  — <reason why fix wasn't applied or is incomplete>
  ...

Needs review (<N>, require human answers):
  ? DPDP-CON-01  Notice / consent not captured — answer in .privtrace.yml
  ...
```

If the score did not improve for a fixed rule, say why (e.g. "The rule has multiple locations; fixed 2 of 3 — see DPDP-SEC-02 findings for the remaining location at app/worker.py:88").

---

## Guardrails

- **Never touch files outside the repo root** passed in Step 1.
- **Never delete tests** to make the scan pass.
- **Never suppress findings** with `# privtrace-ignore` comments unless the user explicitly asks and provides a reason.
- **Ask** before any change that would: add a new dependency, restructure a module, touch a migration file, or change more than 3 files for one rule.
- If a fix is blocked (e.g. requires a DB migration you can't run), note it as "deferred — requires migration" in the report.

---

## Useful commands

```bash
# Get fix prompt for a specific rule (AI-generated, offline)
privtrace prompt DPDP-SEC-02

# Get fix prompts for all failing findings
privtrace prompt --all --top 10 > fixes.md

# Re-scan with baseline to see only regressions
privtrace scan . --packs dpdp,security --baseline /tmp/privtrace-before.json
```
