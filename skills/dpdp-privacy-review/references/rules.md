# PrivTrace rules reference — DPDP 2023 + Security baseline

> Generated from `packs/dpdp-2023.yaml` and `packs/security-baseline.yaml`.
> Regenerate with: `python scripts/gen_rules_reference.py`
>
> References are engineering summaries. All findings are engineering evidence,
> not legal advice. Citations are marked `[unverified]` until checked against
> the official gazette text.

---

## Digital Personal Data Protection Act, 2023 + DPDP Rules, 2025

Jurisdiction: IN · Status: upcoming · Effective: 2027-05-13
Source: https://www.meity.gov.in/data-protection-framework

| Rule ID | Severity | Type | Title |
|---|---|---|---|
| DPDP-SEC-01 | critical | automated | Personal data sent to third-party AI without redaction |
| DPDP-SEC-02 | high | automated | Personal data written to application logs |
| DPDP-SEC-03 | critical | automated | Passwords stored or logged without hashing |
| DPDP-SEC-04 | medium | automated | Sensitive identifiers stored without encryption or masking |
| DPDP-ERA-01 | critical | automated | Erasure does not reach every store holding personal data |
| DPDP-RET-01 | medium | automated | Personal data cached with no expiry |
| DPDP-RET-02 | medium | hybrid | No retention / purge mechanism for stored personal data |
| DPDP-CON-01 | high | hybrid | Notice / consent not captured where personal data is collected |
| DPDP-MIN-01 | medium | automated | Sensitive identifiers collected — confirm necessity |
| DPDP-TP-01 | high | automated | Personal data shared with third parties (APIs, analytics, AI) |
| DPDP-PRC-01 | high | manual | Contracts with Data Processors (including AI vendors) |
| DPDP-BRE-01 | high | manual | Personal data breach intimation process |
| DPDP-CHD-01 | high | hybrid | Children's personal data and verifiable parental consent |
| DPDP-GRV-01 | medium | manual | Contact person and grievance redressal published |
| DPDP-XB-01 | medium | manual | Cross-border transfer of personal data |
| DPDP-BRE-02 | high | hybrid | Breach-notification readiness in code (detect, record, notify) |
| DPDP-CON-02 | high | hybrid | Consent withdrawal as easy as giving consent |
| DPDP-CM-01 | low | hybrid | Consent Manager integration readiness |

---

### DPDP-SEC-01 — Personal data sent to third-party AI without redaction
**Severity:** critical · **Type:** automated · **Reference:** DPDP Act 2023, s.8(5) (reasonable security safeguards); DPDP Rules 2025, Rule 6 [unverified]

**Why it matters:** Prompts sent to an LLM API leave your systems and may be logged or retained by the provider. Sending names, phone numbers or ID numbers there without need widens who can see the data and makes a breach more likely.

**Fix:** Redact or pseudonymise identifiers before building prompts (e.g. replace PAN/phone/email with placeholders), send only the fields the task needs, and keep the mapping server-side.

---

### DPDP-SEC-02 — Personal data written to application logs
**Severity:** high · **Type:** automated · **Reference:** DPDP Act 2023, s.8(5) (reasonable security safeguards); DPDP Rules 2025, Rule 6 [unverified]

**Why it matters:** Logs are copied to many places (log platforms, support tickets, backups) and are rarely covered by access controls or erasure. Personal data in logs is a common breach source.

**Fix:** Log identifiers (user_id, request_id) instead of personal fields, never log raw request bodies, and add a redacting logging filter as a safety net.

---

### DPDP-SEC-03 — Passwords stored or logged without hashing
**Severity:** critical · **Type:** automated · **Reference:** DPDP Act 2023, s.8(5) (reasonable security safeguards) [unverified]

**Why it matters:** A database leak exposes every user's password, which people reuse elsewhere. Plaintext or fast-hashed (MD5/SHA) passwords are not a reasonable safeguard.

**Fix:** Hash passwords with bcrypt or argon2 (e.g. passlib CryptContext) and never log them.

---

### DPDP-SEC-04 — Sensitive identifiers stored without encryption or masking
**Severity:** medium · **Type:** automated · **Reference:** DPDP Act 2023, s.8(5); DPDP Rules 2025, Rule 6 (encryption, obfuscation or masking) [unverified]

**Why it matters:** Government IDs and financial identifiers are high-value targets. Encrypting or masking them limits the damage of a database or backup leak.

**Fix:** Encrypt sensitive columns at the application layer (or use DB column encryption), store only masked/last-4 values where full values aren't needed.

---

### DPDP-ERA-01 — Erasure does not reach every store holding personal data
**Severity:** critical · **Type:** automated · **Reference:** DPDP Act 2023, s.8(7) (erasure on withdrawal / purpose served) and s.12 (right to erasure) [unverified]

**Why it matters:** When a user withdraws consent or asks for erasure, their data must be removed everywhere you keep it. Deleting only the main DB row leaves copies in caches, vector stores and files.

**Fix:** Make the delete-user handler remove the user's data from every store found in the data-flow map (DB rows, embeddings, cache keys, files), or enqueue a job that does, and test it.

---

### DPDP-RET-01 — Personal data cached with no expiry
**Severity:** medium · **Type:** automated · **Reference:** DPDP Act 2023, s.8(7) (erase when the specified purpose is no longer served) [unverified]

**Why it matters:** Cache entries without a TTL live forever and are usually forgotten by erasure processes.

**Fix:** Set a TTL on every cache write that contains personal data (e.g. redis `set(..., ex=3600)`).

---

### DPDP-RET-02 — No retention / purge mechanism for stored personal data
**Severity:** medium · **Type:** hybrid · **Reference:** DPDP Act 2023, s.8(7) and s.8(8); DPDP Rules 2025, Rule 8 (time period for erasure) [unverified]

**Why it matters:** Keeping personal data indefinitely increases breach impact and conflicts with storage limitation.

**Fix:** Define retention periods per data type and add a scheduled purge job (or DB/storage lifecycle policies).

---

### DPDP-CON-01 — Notice / consent not captured where personal data is collected
**Severity:** high · **Type:** hybrid · **Reference:** DPDP Act 2023, s.5 (notice) and s.6 (consent); DPDP Rules 2025, Rule 3 [unverified]

**Why it matters:** Consent must be free, specific, informed and unambiguous, and you must be able to show when and to which notice it was given.

**Fix:** Add consent fields to sign-up/collection models (e.g. `consent_given`, `consent_purpose`, `notice_version`, `consented_at`) and store them with the record.

---

### DPDP-MIN-01 — Sensitive identifiers collected — confirm necessity
**Severity:** medium · **Type:** automated · **Reference:** DPDP Act 2023, s.6(1) (consent limited to personal data necessary for the specified purpose) [unverified]

**Why it matters:** Every extra identifier you collect is one more thing that can leak and that you must protect and erase.

**Fix:** Drop fields not needed for the stated purpose, or make them optional and collect them only when needed.

---

### DPDP-TP-01 — Personal data shared with third parties (APIs, analytics, AI)
**Severity:** high · **Type:** automated · **Reference:** DPDP Act 2023, s.8(1) and s.8(2) (responsibility for processing by Data Processors) [unverified]

**Why it matters:** You stay responsible for personal data you hand to processors such as LLM vendors, analytics or SMS providers.

**Fix:** List every third party that receives personal data, send only what each needs, and cover each with a contract.

---

### DPDP-PRC-01 — Contracts with Data Processors (including AI vendors)
**Severity:** high · **Type:** manual · **Reference:** DPDP Act 2023, s.8(2) (engage a Data Processor only under a valid contract) [unverified]

**Why it matters:** Without a contract you cannot control how a vendor uses, retains or deletes your users' data.

**Fix:** Sign a data processing agreement with each vendor covering purpose, security, retention and deletion.

---

### DPDP-BRE-01 — Personal data breach intimation process
**Severity:** high · **Type:** manual · **Reference:** DPDP Act 2023, s.8(6) (intimation of breach to the Board and affected Data Principals); DPDP Rules 2025, Rule 7 [unverified]

**Why it matters:** Breach notification deadlines are short; without a rehearsed process they are easy to miss.

**Fix:** Write and rehearse an incident runbook with owners, templates and timelines.

---

### DPDP-CHD-01 — Children's personal data and verifiable parental consent
**Severity:** high · **Type:** hybrid · **Reference:** DPDP Act 2023, s.9 (processing of personal data of children); DPDP Rules 2025, Rule 10 [unverified]

**Why it matters:** Processing children's data has stricter conditions, including verifiable parental consent.

**Fix:** Add an age check at sign-up and a verifiable parental-consent flow for users under 18.

---

### DPDP-GRV-01 — Contact person and grievance redressal published
**Severity:** medium · **Type:** manual · **Reference:** DPDP Act 2023, s.8(9) (contact details), s.8(10) and s.13 (grievance redressal) [unverified]

**Why it matters:** Users need a reachable channel to exercise their rights and complain.

**Fix:** Publish a privacy contact and grievance process in the app and privacy notice, and staff it.

---

### DPDP-XB-01 — Cross-border transfer of personal data
**Severity:** medium · **Type:** manual · **Reference:** DPDP Act 2023, s.16 (processing outside India) [unverified]

**Why it matters:** The Central Government may restrict transfers to notified countries; cloud and AI APIs often process data abroad.

**Fix:** Record the processing region of each vendor and prefer India regions where available.

---

### DPDP-BRE-02 — Breach-notification readiness in code (detect, record, notify)
**Severity:** high · **Type:** hybrid · **Reference:** DPDP Act 2023, s.8(6); DPDP Rules 2025, Rule 7 (intimation of personal data breach to each affected Data Principal and to the Board) [unverified] · **Effective:** 2027-05-13

**Why it matters:** Rule 7 requires notifying every affected Data Principal without delay and the Board, with a detailed report later. That is only possible if you can query who was affected and have the notice templates and contact path ready before the breach.

**Fix:** Add an incident module: a breach record (what, when, which stores), a query that lists affected users from the data-flow map, notice templates in the user's language, and a Board-report checklist. PrivTrace's Blast Radius simulator drafts the notices.

---

### DPDP-CON-02 — Consent withdrawal as easy as giving consent
**Severity:** high · **Type:** hybrid · **Reference:** DPDP Act 2023, s.6(4) (withdraw consent with comparable ease); DPDP Rules 2025, Rule 3 [unverified] · **Effective:** 2027-05-13

**Why it matters:** Consent that can be given in one click but withdrawn only by emailing support is not freely withdrawable. Withdrawal must also stop downstream processing (analytics, AI, processors).

**Fix:** Expose a withdraw-consent endpoint/UI next to the consent capture, record the withdrawal with a timestamp, stop processing for that purpose, and cascade to processors and erasure.

---

### DPDP-CM-01 — Consent Manager integration readiness
**Severity:** low · **Type:** hybrid · **Reference:** DPDP Act 2023, s.6(7)-(9) (Consent Managers); DPDP Rules 2025, Rule 4 and First Schedule (registration and obligations of Consent Managers) [unverified] · **Effective:** 2026-11-13

**Why it matters:** The Consent Manager regime (Rule 4) applies first, a year after the Rules were published. Users may manage consent through a Consent Manager platform, and your consent records must then be interoperable with it.

**Fix:** Model consent as artefacts (who, purpose, data items, time, source) with a source field that can be a Consent Manager, and expose an endpoint that accepts withdrawal notices from it.

---

## Security baseline (OWASP-style)

Jurisdiction: Global · Status: standard · Effective: 2021-09-24
Source: https://owasp.org/Top10/

| Rule ID | Severity | Type | Title |
|---|---|---|---|
| SECB-SECRET-01 | critical | automated | Hardcoded secrets or API keys |
| SECB-SECRET-02 | high | automated | .env file committed to the repository |
| SECB-PWD-01 | critical | automated | Plaintext or weakly hashed passwords |
| SECB-INJ-01 | high | automated | SQL built with string formatting |
| SECB-CFG-01 | medium | automated | Debug mode enabled |
| SECB-CFG-02 | medium | automated | CORS open to all origins |
| SECB-TLS-01 | high | automated | Plain HTTP or disabled TLS verification for external calls |
| SECB-AUTH-01 | high | automated | DELETE endpoints without an auth dependency |
| SECB-LOG-01 | high | automated | Sensitive information in log files |
| SECB-LLM-01 | high | automated | Sensitive information disclosed to an LLM |
| SECB-DATA-01 | medium | automated | Personal identifiers hardcoded in code, fixtures or sample data |
| SECB-MAN-01 | medium | manual | Dependency vulnerability scanning |
| SECB-MAN-02 | high | manual | Encryption at rest for production data stores |

---

### SECB-SECRET-01 — Hardcoded secrets or API keys
**Severity:** critical · **Type:** automated · **Reference:** CWE-798 Use of Hard-coded Credentials; OWASP Top 10:2021 A07 [unverified]

**Why it matters:** Anyone with read access to the repo (or a leaked copy) can use the key to reach your data and bill your accounts.

**Fix:** Move secrets to environment variables or a secret manager (e.g. Google Secret Manager), rotate the exposed keys.

---

### SECB-SECRET-02 — .env file committed to the repository
**Severity:** high · **Type:** automated · **Reference:** CWE-540 Inclusion of Sensitive Information in Source Code [unverified]

**Why it matters:** .env files usually hold production credentials and stay in git history even after deletion.

**Fix:** Remove the file, add `.env` to .gitignore, commit a `.env.example` with placeholders, rotate the secrets.

---

### SECB-PWD-01 — Plaintext or weakly hashed passwords
**Severity:** critical · **Type:** automated · **Reference:** CWE-256 Plaintext Storage of a Password; CWE-916 Insufficient Computational Effort; OWASP Top 10:2021 A02 [unverified]

**Why it matters:** A leaked table of plaintext or MD5/SHA passwords can be cracked quickly and reused against other services.

**Fix:** Use bcrypt or argon2 via passlib/argon2-cffi; migrate existing hashes on next login.

---

### SECB-INJ-01 — SQL built with string formatting
**Severity:** high · **Type:** automated · **Reference:** CWE-89 SQL Injection; OWASP Top 10:2021 A03 Injection [unverified]

**Why it matters:** User input concatenated into SQL can read or delete any data in the database.

**Fix:** Use bound parameters, e.g. execute("... WHERE id = :id", {"id": user_id}), or the ORM query builder.

---

### SECB-CFG-01 — Debug mode enabled
**Severity:** medium · **Type:** automated · **Reference:** CWE-489 Active Debug Code; OWASP Top 10:2021 A05 Security Misconfiguration [unverified]

**Why it matters:** Debug mode exposes stack traces, config and sometimes interactive consoles to anyone who triggers an error.

**Fix:** Drive debug from an environment variable that defaults to off; never enable it in production.

---

### SECB-CFG-02 — CORS open to all origins
**Severity:** medium · **Type:** automated · **Reference:** CWE-942 Permissive Cross-domain Policy with Untrusted Domains; OWASP Top 10:2021 A05 [unverified]

**Why it matters:** Any website can call your API from a user's browser, which can expose user data.

**Fix:** List the exact frontend origins in `allow_origins`.

---

### SECB-TLS-01 — Plain HTTP or disabled TLS verification for external calls
**Severity:** high · **Type:** automated · **Reference:** CWE-319 Cleartext Transmission of Sensitive Information; CWE-295 Improper Certificate Validation; OWASP Top 10:2021 A02 [unverified]

**Why it matters:** Data sent over plain HTTP or with verification disabled can be read or altered in transit.

**Fix:** Use https:// endpoints and keep certificate verification on.

---

### SECB-AUTH-01 — DELETE endpoints without an auth dependency
**Severity:** high · **Type:** automated · **Reference:** CWE-306 Missing Authentication for Critical Function [unverified]

**Why it matters:** An unauthenticated delete endpoint lets anyone delete other users' data.

**Fix:** Require an authenticated user (e.g. `Depends(get_current_user)`) and check they own the resource.

---

### SECB-LOG-01 — Sensitive information in log files
**Severity:** high · **Type:** automated · **Reference:** CWE-532 Insertion of Sensitive Information into Log File; OWASP Top 10:2021 A09 [unverified]

**Why it matters:** Logs are widely accessible and long-lived; personal data in them leaks easily.

**Fix:** Log IDs not values, never log request bodies, and install a redacting log filter.

---

### SECB-LLM-01 — Sensitive information disclosed to an LLM
**Severity:** high · **Type:** automated · **Reference:** OWASP Top 10 for LLM Applications 2025, LLM02 Sensitive Information Disclosure [unverified]

**Why it matters:** Prompts can be retained by the provider, appear in model outputs, or be exposed through prompt injection.

**Fix:** Redact identifiers before prompting; pass only what the model needs.

---

### SECB-DATA-01 — Personal identifiers hardcoded in code, fixtures or sample data
**Severity:** medium · **Type:** automated · **Reference:** CWE-359 Exposure of Private Personal Information to an Unauthorized Actor [unverified]

**Why it matters:** Real identifiers in a repo spread to every clone, CI log and backup.

**Fix:** Replace with obviously fake values (e.g. generated test IDs) and purge from git history if real.

---

### SECB-MAN-01 — Dependency vulnerability scanning
**Severity:** medium · **Type:** manual · **Reference:** OWASP Top 10:2021 A06 Vulnerable and Outdated Components [unverified]

**Why it matters:** Most real-world breaches use known vulnerabilities in outdated libraries.

**Fix:** Enable Dependabot or add `pip-audit` / `npm audit` to CI and fix findings.

---

### SECB-MAN-02 — Encryption at rest for production data stores
**Severity:** high · **Type:** manual · **Reference:** OWASP Top 10:2021 A02 Cryptographic Failures [unverified]

**Why it matters:** Disk-level encryption protects data if storage media or snapshots leak.

**Fix:** Enable encryption at rest on Cloud SQL, Memorystore, storage buckets and backups (default on most GCP services — confirm).

---
