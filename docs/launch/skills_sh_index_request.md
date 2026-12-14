# Index request: dhwani1608/PrivTrace

<!-- Draft issue text for vercel-labs/skills or agentskills.io index -->

**Title:** Add dhwani1608/PrivTrace — DPDP 2023 privacy scanner skills

---

Hi! I'd like to add **PrivTrace** to the skills index.

**Repo:** https://github.com/dhwani1608/PrivTrace  
**Skills:** 3 (in `skills/`)

| Skill | What it does |
|---|---|
| `dpdp-privacy-review` | Manual code review for India's DPDP Act 2023 + security baseline — no install needed, works on any pasted code or diff |
| `privtrace-scan` | Runs `privtrace scan` (or falls back to `uvx privtrace`) and summarises the score + top findings by severity |
| `privtrace-fix` | Applies fixes one rule at a time and re-scans to confirm the score improved |

**Install:**
```bash
npx skills add dhwani1608/PrivTrace
# or Claude Code plugin:
/plugin install dhwani1608/PrivTrace
```

**Why it might be useful to index:**  
India's DPDP Rules 2025 were notified in April 2025 and most obligations start 13 May 2027. A lot of developers building in India are starting to ask "is my app DPDP-ready?" and don't know where to start. These skills give any agent a starting point without requiring a separate install for the review skill.

SKILL.md files follow the spec (name matches folder, description under 1024 chars, no frontmatter other than the required fields). Happy to adjust anything if the index has stricter requirements.

Thanks!
