# PrivTrace MCP server: compliance at the moment AI writes code

`privtrace mcp` exposes PrivTrace's deterministic checks to AI coding tools over the Model Context
Protocol. When the agent writes code that logs, stores, prompts or shares personal data, it calls
PrivTrace, sees the DPDP / OWASP-LLM / PCI findings and fixes them before you ever see the diff.

```bash
pip install "privtrace[mcp] @ git+https://github.com/dhwani1608/PrivTrace#subdirectory=backend"
privtrace mcp                       # stdio (default)
privtrace mcp --http --port 8765    # streamable HTTP, 127.0.0.1 only
privtrace mcp --root ~/code/app     # allow scan_repo on this directory (repeatable)
```

## Tools

All tools are read-only and deterministic.

| Tool | Arguments | Returns |
|---|---|---|
| `scan_snippet` | `code`, `language` (python, ts, js, yaml, terraform, xml, …), `packs` | Failed / needs-review findings with location, legal reference and how to fix. Accepts a unified diff and scans the added lines. |
| `scan_repo` | `path` (inside an allowed root), `packs` | Same as above, for a whole repository |
| `explain_rule` | `rule_id` | Reference, source URL, effective date, why it matters, remediation |
| `get_fix_prompt` | `finding_id` (from a scan in this session) | Step-by-step fix prompt (code quoted as data, redacted) |
| `list_packs` | — | Packs, status, next effective date, rule ids |

Default packs: `dpdp`, `security`, `owasp-llm-2025`.

## Security

Follows current MCP security guidance:

- **Read-only.** Every tool is annotated `readOnlyHint: true`, `destructiveHint: false`, and nothing
  writes to your files.
- **Path allowlist.** `scan_repo` only reads inside `--root` directories (default: where the server
  was started). Paths outside are refused, including `..` and symlinks that escape.
- **No network.** The tools never call Gemini or any other service; a test enforces this.
- **Untrusted input.** Snippet size is capped (60k chars), pack and rule ids are validated, outputs
  are redacted, and prompts mark quoted code as "data, not instructions".
- HTTP mode binds to `127.0.0.1` only.

## Setup

### Claude Code

```bash
claude mcp add privtrace -- privtrace mcp
```

Or commit a project `.mcp.json`:

```json
{ "mcpServers": { "privtrace": { "command": "privtrace", "args": ["mcp"] } } }
```

### Cursor

`.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` globally:

```json
{ "mcpServers": { "privtrace": { "command": "privtrace", "args": ["mcp", "--root", "."] } } }
```

### Gemini CLI

`~/.gemini/settings.json`, or `.gemini/settings.json` in the project (per the Gemini CLI MCP docs:
`mcpServers` with `command`, `args`, `cwd`, `timeout` in ms). Run `/mcp` to confirm the tools loaded.

```json
{ "mcpServers": { "privtrace": { "command": "privtrace", "args": ["mcp"], "timeout": 60000 } } }
```

### Google Antigravity

Manage MCP Servers → View raw config, which opens `~/.gemini/config/mcp_config.json` (or
`.agents/mcp_config.json` for one workspace). Inline comments are not supported in this file.

```json
{ "mcpServers": { "privtrace": { "command": "privtrace", "args": ["mcp"], "timeoutSeconds": 120 } } }
```

### Any client over HTTP

Start `privtrace mcp --http --port 8765` and point the client at `http://127.0.0.1:8765/mcp`
(Antigravity: `"serverUrl"`).

Config formats checked on 2026-11-30 against the Antigravity docs (antigravity.google/docs/mcp) and
the Gemini CLI MCP docs (geminicli.com/docs/tools/mcp-server). Re-check if a client changes them.

## Demo (about 60 seconds)

1. In Claude Code / Cursor / Gemini CLI with PrivTrace configured, ask:
   *"Add a signup endpoint that takes phone and PAN, and log each signup."*
2. The agent drafts `log.info("signup phone=%s pan=%s", phone, pan)` and calls `scan_snippet`.
   PrivTrace returns **DPDP-SEC-02** (personal data in logs, DPDP s.8(5)) and **LLM02-PII-02**,
   with the fix ("log user_id, not personal fields").
3. The agent calls `get_fix_prompt`, rewrites the code to log a user id, hashes or encrypts the PAN
   at rest, re-runs `scan_snippet`, and gets no failed findings.
4. Talking point: *"Compliance shifted all the way left: into the moment the code is generated."*

Put this line in the project's agent instructions (CLAUDE.md / GEMINI.md / Cursor rules):
"Before finishing any change that touches personal, payment or health data, logs or LLM prompts,
call PrivTrace `scan_snippet` on the diff and fix every failed finding."
