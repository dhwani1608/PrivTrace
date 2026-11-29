"""Milestone 6: PrivTrace MCP server (read-only, path allowlist, no network, untrusted input)."""

from __future__ import annotations

import asyncio
import json
import socket
import sys

import pytest

from privtrace.mcp_server.server import Guard, added_lines, build_server, explain_rule, get_fix_prompt, list_packs, scan_repo, scan_snippet

SIGNUP = '''
import logging
log = logging.getLogger(__name__)
def signup(phone, pan_number):
    log.info("new signup phone=%s pan=%s", phone, pan_number)
'''
FIXED = '''
import logging
log = logging.getLogger(__name__)
def signup(user_id, phone, pan_number):
    log.info("new signup user_id=%s", user_id)
'''


def test_snippet_finds_dpdp_violation_and_clean_code_passes():
    g = Guard()
    bad = scan_snippet(g, SIGNUP, "python", ["dpdp", "owasp-llm-2025"])
    rules = {f["rule_id"] for f in bad["findings"] if f["status"] == "failed"}
    assert {"DPDP-SEC-02", "LLM02-PII-02"} <= rules
    assert all(f["location"].startswith("snippet.py:") for f in bad["findings"])  # no checklist noise
    assert "not legal advice" in bad["disclaimer"]
    good = scan_snippet(g, FIXED, "python", ["dpdp"])
    assert not [f for f in good["findings"] if f["status"] == "failed"]


def test_fix_prompt_for_a_finding_from_this_session():
    g = Guard()
    res = scan_snippet(g, SIGNUP, "python", ["dpdp"])
    fid = next(f["id"] for f in res["findings"] if f["rule_id"] == "DPDP-SEC-02")
    p = get_fix_prompt(g, fid)
    assert "DPDP-SEC-02" in p["prompt"] and "98765" not in p["prompt"]
    with pytest.raises(ValueError):
        get_fix_prompt(Guard(), fid)  # another session cannot read it


def test_diff_input_scans_only_added_lines():
    diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,4 @@\n import logging\n+log = logging.getLogger(__name__)\n+def f(email):\n+    log.info('%s', email)\n"
    assert "log.info" in added_lines(diff) and "+++" not in added_lines(diff)
    res = scan_snippet(Guard(), diff, "python", ["dpdp"])
    assert any(f["rule_id"] == "DPDP-SEC-02" for f in res["findings"])


def test_scan_repo_respects_allowlist(tmp_path):
    inside = tmp_path / "repo"
    inside.mkdir()
    (inside / "a.py").write_text(SIGNUP)
    g = Guard([tmp_path])
    assert scan_repo(g, str(inside), ["dpdp"])["failed"] >= 1
    with pytest.raises(PermissionError):
        scan_repo(g, str(tmp_path.parent))
    with pytest.raises(PermissionError):
        scan_repo(g, str(inside / ".." / ".."))


def test_untrusted_input_limits_and_validation():
    with pytest.raises(ValueError, match="too large"):
        scan_snippet(Guard(), "x = 1\n" * 20_000)
    with pytest.raises(ValueError, match="unknown pack"):
        scan_snippet(Guard(), "x = 1", packs=["no-such-pack"])
    with pytest.raises(ValueError):
        explain_rule("NOPE-1")
    assert explain_rule("dpdp-sec-02")["reference"].startswith("DPDP Act")
    assert any(p["id"] == "owasp-llm-2025" for p in list_packs())


def test_tools_are_read_only_and_make_no_network_calls(monkeypatch):
    real_connect = socket.socket.connect

    def no_net(self, address, *a, **k):
        host = address[0] if isinstance(address, tuple) else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):  # asyncio uses a loopback socketpair on Windows
            raise AssertionError(f"MCP tools must not open network connections ({host})")
        return real_connect(self, address, *a, **k)

    monkeypatch.setattr(socket.socket, "connect", no_net)
    server = build_server(Guard())
    tools = asyncio.run(server.list_tools())
    assert {t.name for t in tools} == {"scan_snippet", "scan_repo", "explain_rule", "get_fix_prompt", "list_packs"}
    assert all(t.annotations and t.annotations.read_only_hint and not t.annotations.destructive_hint for t in tools)
    out = asyncio.run(server.call_tool("scan_snippet", {"code": SIGNUP, "packs": ["dpdp"]}))
    assert "DPDP-SEC-02" in json.dumps(out.model_dump() if hasattr(out, "model_dump") else str(out), default=str)


def test_stdio_round_trip():
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    async def main():
        params = StdioServerParameters(command=sys.executable, args=["-m", "privtrace.cli", "mcp"])
        async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            res = await s.call_tool("scan_snippet", {"code": SIGNUP, "packs": ["dpdp"]})
            bad = await s.call_tool("scan_repo", {"path": "/"})
            return res, bad

    res, bad = asyncio.run(main())
    data = res.structured_content or json.loads(res.content[0].text)
    assert data["failed"] >= 1
    assert bad.is_error and "allowed roots" in bad.content[0].text
