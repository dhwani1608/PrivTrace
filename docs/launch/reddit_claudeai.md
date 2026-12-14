# r/ClaudeAI post draft

**Title:** I made a Claude Code plugin that checks your codebase for India's DPDP privacy law — demo goes 6/100 → 100/100

---

Built a Claude Code plugin called **PrivTrace** that adds three skills to Claude:

1. **`dpdp-privacy-review`** — paste any code and ask "is this DPDP-compliant?" (no install needed, Claude reasons about the code directly using a checklist of 18 rules)
2. **`privtrace-scan`** — Claude runs `privtrace scan` on your whole repo, picks the right compliance packs based on context (DPDP, HIPAA, PCI, RBI etc.), and summarises the score + top findings
3. **`privtrace-fix`** — Claude fixes findings one rule at a time, re-scans after each change, and shows you the before/after score

**Install in Claude Code:**
```bash
/plugin install dhwani1608/PrivTrace
```

After that, just ask:
- *"is this app DPDP-ready?"*
- *"scan this repo for privacy issues"*
- *"fix the DPDP findings"*

**Demo I ran:** a deliberately broken FastAPI chatbot app. Claude scanned it (6/100, Critical), listed 14 failing rules with exact file:line evidence, then fixed them — redacting PII before LLM calls, removing body logging, adding password hashing, fixing the deletion endpoint to clear Redis + pgvector too. Re-scan: **100/100, Low risk**.

DPDP is India's privacy law (like GDPR but for India). The obligations kick in **13 May 2027** so if you're building for Indian users, now's a good time to check.

Repo: https://github.com/dhwani1608/PrivTrace

> Findings are engineering evidence, not legal advice.
