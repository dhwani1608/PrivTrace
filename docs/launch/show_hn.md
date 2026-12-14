# Show HN draft

**Title:** Show HN: PrivTrace – scan your codebase for India's DPDP Act before May 2027

---

**First comment (the builder's explanation):**

Hey HN. I'm Dhwani, a student builder. I built this because India's Digital Personal Data Protection Act (DPDP 2023) + Rules 2025 have a compliance deadline of **13 May 2027** and most developers I know have no idea what that means for their code.

PrivTrace scans a codebase statically — no code leaves the machine — and tells you: which personal data flows to logs, to LLM prompts, to caches without TTLs; whether the deletion endpoint actually erases from every store (Postgres, Redis, pgvector); whether there's a consent check at signup. It outputs a score (0–100) with file:line evidence and a concrete diff for each finding.

**What's new today:** I packaged it as Agent Skills so you can use it directly from Claude Code, Codex, Cursor or Copilot:

```bash
# Claude Code
/plugin install dhwani1608/PrivTrace

# Any agent supporting the skills.sh standard
npx skills add dhwani1608/PrivTrace

# CLI
pipx install privtrace
uvx privtrace scan . --packs dpdp,security
```

The `dpdp-privacy-review` skill works with zero install — just paste your code and ask "is this DPDP-ready?". The `privtrace-scan` skill runs the full automated scan. `privtrace-fix` applies fixes one rule at a time and re-scans.

I tested it on a deliberately non-compliant demo FastAPI app: **6/100 → 100/100** after the agent applies the fixes.

Repo: https://github.com/dhwani1608/PrivTrace  
Live demo: https://privtrace-836138728232.asia-south1.run.app

Happy to answer questions. The rule packs are plain YAML so you can read exactly what each rule checks and why.

> Findings are engineering evidence, not legal advice.
