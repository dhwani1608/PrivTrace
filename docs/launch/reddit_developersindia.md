# r/developersIndia post draft

**Title:** I built a tool that scans your codebase for DPDP Act issues — now works as an AI coding agent skill

---

Hey everyone. I'm a student and I've been trying to understand what DPDP 2023 + the Rules actually require *in code*. Not the legal side — the engineering side. Things like:

- Are phone numbers / Aadhaar numbers getting logged?
- Is your delete endpoint actually deleting from Redis and pgvector too, or just Postgres?
- Is PII going into your LLM prompts without redaction?
- Do you have a consent field at signup?

I built **PrivTrace** to check this stuff automatically. It scans your code statically (nothing leaves your machine), gives you a score out of 100, and shows the exact file and line for each finding. It also generates a diff you can copy-paste as a fix prompt to your AI assistant.

**What I shipped today:** agent skills. So if you use Claude Code, Codex, Cursor or Copilot, you can just ask your agent "is this app DPDP-ready?" and it'll run the scan for you.

```bash
# Claude Code
/plugin install dhwani1608/PrivTrace

# or CLI
pipx install privtrace
uvx privtrace scan . --packs dpdp,security
```

The deadline for most DPDP obligations is **13 May 2027** — not super far. I figure now's a good time to start understanding what's actually required.

Would love feedback, especially from anyone who's been thinking about DPDP compliance for their startup or side project. I know the rules are still being interpreted but the engineering checklist items (don't log PII, honour deletion requests, have a consent mechanism) seem pretty clear.

GitHub: https://github.com/dhwani1608/PrivTrace

> These are engineering findings, not legal advice — the readme says this clearly.
