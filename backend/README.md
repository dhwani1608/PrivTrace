# PrivTrace

[![PyPI](https://img.shields.io/pypi/v/privtrace)](https://pypi.org/project/privtrace/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/dhwani1608/PrivTrace/blob/main/LICENSE)
[![skills.sh](https://skills.sh/b/dhwani1608/PrivTrace)](https://skills.sh/dhwani1608/PrivTrace)

**Multi-framework compliance scanner for codebases.** PrivTrace scans your code against the compliance packs you pick — India's DPDP Act 2023 + Rules 2025, IT Act/SPDI, CERT-In, GDPR subset, OWASP LLM 2025, PCI DSS 4.0.1, HIPAA, RBI Digital Lending and more — traces where personal data flows (DB, logs, LLM prompts, vector stores, caches, third-party APIs), and produces a scored report with file:line evidence and concrete fixes.

> Findings are engineering evidence, **not legal advice**. Results are "passed / failed / needs review", never a legal verdict.

---

## Install

```bash
# CLI only (offline, no API key needed)
pipx install privtrace

# With Gemini-powered explanations and fix prompts
pip install "privtrace[ai]"

# With MCP server (for AI coding tools)
pip install "privtrace[mcp]"

# Everything
pip install "privtrace[full]"

# Zero-install one-shot scan
uvx privtrace scan . --packs dpdp,security
```

Requires Python ≥ 3.11.

---

## Quick start

```bash
# Scan a repo for DPDP + security issues
privtrace scan ./my-app --packs dpdp,security

# Output options
privtrace scan ./my-app --packs dpdp,security \
  --out report.html \
  --out report.json \
  --out report.pdf

# CI gate (exits 1 if the gate fails)
privtrace ci . --packs dpdp,security --min-score 80

# List available packs (16 total)
privtrace packs list

# Initialise a .privtrace.yml config
privtrace init --profile saas-india
```

---

## Use from your AI coding agent

Three skills ship with the repo — a no-install DPDP code reviewer, an automated scanner, and an auto-fixer:

```bash
# Claude Code plugin (skills + MCP server)
/plugin install dhwani1608/PrivTrace

# Any agent supporting the skills.sh standard
npx skills add dhwani1608/PrivTrace
```

After installing, ask your agent:
- *"is this app DPDP-ready?"* → triggers `dpdp-privacy-review`
- *"scan this repo for privacy issues"* → triggers `privtrace-scan`
- *"fix the DPDP findings"* → triggers `privtrace-fix`

**MCP server** (add to your `.mcp.json`):
```json
{
  "mcpServers": {
    "privtrace": { "command": "uvx", "args": ["privtrace", "mcp"] }
  }
}
```

---

## Packs (16 total, 166+ rules)

| Pack | Jurisdiction | Rules |
|---|---|---|
| `dpdp` | India — DPDP Act 2023 + Rules 2025 | 18 |
| `security` | Global — OWASP-style baseline | 13 |
| `it-act-spdi` | India — IT Act + SPDI Rules | — |
| `cert-in` | India — CERT-In Directions 2022 | — |
| `gdpr-subset` | EU | — |
| `owasp-llm-2025` | Global — OWASP LLM Top 10 2025 | — |
| `owasp-agentic-2026` | Global — OWASP Agentic 2026 | — |
| `pci-dss-4` | Global — PCI DSS 4.0.1 | — |
| `hipaa-security` | US | — |
| `rbi-digital-lending` | India — RBI Digital Lending 2025 | — |
| `rbi-payment-storage` | India — RBI payment storage | — |
| `sebi-cscrf` | India — SEBI CSCRF | — |
| `irdai` | India — IRDAI | — |
| `india-ai-governance` | India | — |
| `eu-ai-act` | EU | — |
| `ccpa-cpra` | US-CA | — |

---

## GitHub Actions

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- uses: dhwani1608/PrivTrace@main
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: privtrace-report/privtrace.sarif }
```

See [CI_INTEGRATION.md](https://github.com/dhwani1608/PrivTrace/blob/main/docs/CI_INTEGRATION.md) for full options.

---

## Demo

A deliberately non-compliant FastAPI RAG chatbot scores **6/100, Critical**. After applying the fixes: **100/100, Low risk**.

```bash
privtrace scan demo-app       --packs dpdp,security --out demo.html
privtrace scan demo-app-fixed --packs dpdp,security --baseline demo.json
```

---

## Links

- **Repo:** https://github.com/dhwani1608/PrivTrace
- **Docs:** https://github.com/dhwani1608/PrivTrace/tree/main/docs
- **Live app:** https://privtrace-836138728232.asia-south1.run.app
- **Issues:** https://github.com/dhwani1608/PrivTrace/issues
