# LinkedIn post draft

---

I've been building **PrivTrace** — a tool that scans codebases for personal data risks under India's DPDP Act 2023.

Today I shipped it as an **AI coding agent skill**, so it works directly inside Claude Code, Codex, Cursor, Copilot and any other agent that supports the skills.sh standard.

**What it does:**
- Scans your code for PII in logs, PII in LLM prompts, missing consent checks, broken deletion paths, hardcoded secrets, SQL injection and more
- Scores 0–100 with file:line evidence for every finding
- The fix skill applies patches one rule at a time and re-scans to confirm the score improved
- Works fully offline — no code leaves your machine (AI features optional)

**Install:**
```
/plugin install dhwani1608/PrivTrace     ← Claude Code
npx skills add dhwani1608/PrivTrace      ← skills.sh
pipx install privtrace                   ← CLI
```

The DPDP Rules 2025 were notified in April 2025, with most obligations starting **13 May 2027**. That's about 17 months away — a reasonable timeline to start building the right engineering foundations now (consent at collection, deletion that reaches every store, no PII in logs).

I tested it on a demo app: **6/100 → 100/100** after the agent fixes the automated-rule failures.

This is a student project. Feedback welcome — especially from anyone building for Indian users who's thought about what DPDP means in practice for their stack.

GitHub → https://github.com/dhwani1608/PrivTrace

---
*Findings are engineering evidence, not legal advice.*

<!-- Hashtags: #DPDP #PrivacyEngineering #IndiaStartups #ClaudeCode #OpenSource -->
