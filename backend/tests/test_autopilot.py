"""Milestone 2: Autopilot (sandbox, template + agent strategies, deterministic acceptance, PR output)."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import httpx
import pytest

from privtrace.autopilot.agent import StepResult, ToolCall
from privtrace.autopilot.pr import GitHubAppClient, render_pr_body, write_patch_bundle
from privtrace.autopilot.runner import run_autopilot
from privtrace.autopilot.sandbox import Sandbox, SandboxError

FAKE_EMAIL = "fake.person@example.com"
FAKE_PAN = "ABCPE1234F"

LOG_LEAK = '''
import logging
log = logging.getLogger(__name__)
SUPPORT = "{email}"

def signup(email, phone):
    log.info("signup %s %s", email, phone)
    return True
'''.format(email=FAKE_EMAIL)

INJECTION = '''
from google import genai
from google.genai import types
client = genai.Client(http_options=types.HttpOptions(timeout=30000))
OWNER = "{pan}"

def answer(question, user_name):
    resp = client.models.generate_content(model=M, contents=question,
        config=types.GenerateContentConfig(system_instruction=f"You help {{user_name}}.", max_output_tokens=256))
    return resp.text
'''.format(pan=FAKE_PAN)


def repo(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "repo"
    for rel, src in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src).lstrip(), encoding="utf-8")
    return root


# ------------------------------------------------------------------ sandbox
def test_sandbox_refuses_paths_outside_repo(tmp_path):
    with Sandbox(repo(tmp_path, {"a.py": "x = 1\n"})) as sb:
        for bad in ("../secrets.txt", "/etc/passwd", "C:/Windows/win.ini", "a/../../x"):
            with pytest.raises(SandboxError):
                sb.read_file(bad)


def test_sandbox_reads_redacted_and_patches_real_file(tmp_path):
    root = repo(tmp_path, {"app.py": LOG_LEAK})
    with Sandbox(root) as sb:
        view = sb.read_file("app.py")
        assert FAKE_EMAIL not in view and "[REDACTED:EMAIL]" in view
        with pytest.raises(SandboxError, match="REDACTED"):
            sb.propose_patch("app.py", 'SUPPORT = "[REDACTED:EMAIL]"', 'SUPPORT = "[REDACTED:EMAIL]"  # x')
        sb.propose_patch("app.py", 'log.info("signup %s %s", email, phone)', 'log.info("signup ok")')
        new = (sb.root / "app.py").read_text()
        assert FAKE_EMAIL in new  # untouched line keeps the real value
        assert '    log.info("signup ok")' in new  # indentation preserved
        assert (root / "app.py").read_text() == textwrap.dedent(LOG_LEAK).lstrip()  # source untouched
        assert "+    log.info(\"signup ok\")" in sb.diff()
    assert not sb.root.exists()  # sandbox deleted


def test_sandbox_ambiguous_patch_is_refused(tmp_path):
    with Sandbox(repo(tmp_path, {"a.py": "x = 1\nx = 1\n"})) as sb:
        with pytest.raises(SandboxError, match="2 places"):
            sb.propose_patch("a.py", "x = 1", "x = 2")


# ------------------------------------------------------------------ template strategy (no AI)
def test_template_fix_is_accepted_and_reported(tmp_path):
    root = repo(tmp_path, {"app.py": LOG_LEAK})
    rep = run_autopilot(root, ["dpdp"], top=3)
    fixed = {rid for t in rep.fixed for rid in t.rule_ids}
    assert "DPDP-SEC-02" in fixed
    t = next(t for t in rep.targets if "DPDP-SEC-02" in t.rule_ids)
    assert t.strategy == "template" and t.status == "fixed" and "re-scan" in t.reason
    assert rep.after_score is not None and rep.before_score is not None and rep.after_score > rep.before_score
    assert "def redact_pii(" in rep.file_contents["app.py"]
    compile(rep.file_contents["app.py"], "app.py", "exec")
    body = render_pr_body(rep)
    assert "AI-generated, review before merging" in body and "not legal advice" in body and "DPDP-SEC-02" in body
    assert FAKE_EMAIL not in rep.redacted().diff


def test_patch_bundle_fallback(tmp_path):
    rep = run_autopilot(repo(tmp_path, {"app.py": LOG_LEAK}), ["dpdp"], top=1)
    patch, body = write_patch_bundle(rep, tmp_path / "out")
    assert patch.read_text(encoding="utf-8").startswith("--- a/app.py")
    assert body.read_text(encoding="utf-8").startswith("# PrivTrace Autopilot: fix")


# ------------------------------------------------------------------ agent strategy (scripted Gemini)
class ScriptedModel:
    model = "fake-pro"

    def __init__(self, steps):
        self.steps = list(steps)
        self.sent: list[str] = []

    def start(self, system, task):
        self.sent += [system, task]

    def step(self, tool_results):
        self.sent += [json.dumps(r) for _, r in tool_results]
        calls = self.steps.pop(0) if self.steps else [ToolCall("finish", {"explanation": "done"})]
        return StepResult(calls=calls, usage={"input_tokens": 100, "output_tokens": 20, "cached_tokens": 0})


FIX_INJECTION = [
    [ToolCall("read_file", {"path": "app.py"})],
    [ToolCall("propose_patch", {"path": "app.py",
                                "search": 'config=types.GenerateContentConfig(system_instruction=f"You help {user_name}.", max_output_tokens=256))',
                                "replace": 'config=types.GenerateContentConfig(system_instruction=SYSTEM, max_output_tokens=256))'}),
     ToolCall("propose_patch", {"path": "app.py", "search": "def answer(question, user_name):",
                                "replace": 'SYSTEM = "You are a helpful assistant."\n\ndef answer(question, user_name):'})],
    [ToolCall("run_tests", {})],
    [ToolCall("finish", {"explanation": "Moved the user's name out of the system prompt into a constant instruction."})],
]


def test_agent_fixes_rule_without_template_and_never_sees_pii(tmp_path):
    root = repo(tmp_path, {"app.py": INJECTION})
    model = ScriptedModel(FIX_INJECTION)
    rep = run_autopilot(root, ["owasp-llm-2025"], rule_ids=["LLM01-INJ-01"], top=1, model_factory=lambda: model)
    t = rep.targets[0]
    assert t.status == "fixed" and t.strategy == "agent", t.reason
    assert "system prompt" in t.explanation
    assert rep.model == "fake-pro" and rep.usage and rep.usage[0]["task"] == "autopilot"
    everything = "\n".join(model.sent)
    assert FAKE_PAN not in everything  # leak test: no fixture PII reached the model


def test_agent_patch_that_adds_a_finding_is_rolled_back(tmp_path):
    root = repo(tmp_path, {"app.py": INJECTION})
    bad = [
        [ToolCall("propose_patch", {"path": "app.py",
                                    "search": 'config=types.GenerateContentConfig(system_instruction=f"You help {user_name}.", max_output_tokens=256))',
                                    "replace": 'config=types.GenerateContentConfig(max_output_tokens=256))'}),
         ToolCall("propose_patch", {"path": "app.py", "search": "return resp.text", "replace": "return eval(resp.text)"})],
        [ToolCall("finish", {"explanation": "x"})],
    ]
    rep = run_autopilot(root, ["owasp-llm-2025"], rule_ids=["LLM01-INJ-01"], top=1,
                        model_factory=lambda: ScriptedModel(bad * 3), max_attempts=1)
    t = rep.targets[0]
    assert t.status == "gave_up" and "new finding" in t.reason and "LLM05-OUT-01" in t.reason, t.reason
    assert rep.diff == "" and rep.file_contents == {}


def test_no_ai_and_no_template_gives_up_honestly(tmp_path):
    rep = run_autopilot(repo(tmp_path, {"app.py": INJECTION}), ["owasp-llm-2025"], rule_ids=["LLM01-INJ-01"], top=1)
    assert rep.targets[0].status == "gave_up" and "AI is not available" in rep.targets[0].reason


# ------------------------------------------------------------------ GitHub App PR (mocked API)
def _rsa_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def test_github_app_opens_pr_and_never_merges(tmp_path):
    rep = run_autopilot(repo(tmp_path, {"app.py": LOG_LEAK}), ["dpdp"], top=1)
    calls: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        p = req.url.path
        if p.endswith("/installation"):
            assert req.headers["authorization"].startswith("Bearer ey")  # app JWT
            return httpx.Response(200, json={"id": 7})
        if p.endswith("/access_tokens"):
            assert json.loads(req.content)["permissions"] == {"contents": "write", "pull_requests": "write"}
            return httpx.Response(201, json={"token": "ghs_test"})
        if p == "/repos/acme/app":
            return httpx.Response(200, json={"default_branch": "main"})
        if p.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "base"}})
        if p.endswith("/git/commits/base"):
            return httpx.Response(200, json={"tree": {"sha": "t0"}})
        if p.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": "t1"})
        if p.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "c1"})
        if p.endswith("/git/refs"):
            assert json.loads(req.content)["ref"].startswith("refs/heads/privtrace/autopilot-")
            return httpx.Response(201, json={})
        if p.endswith("/pulls"):
            body = json.loads(req.content)
            assert body["base"] == "main" and "AI-generated" in body["body"]
            return httpx.Response(201, json={"number": 12, "html_url": "https://github.com/acme/app/pull/12"})
        if p.endswith("/labels"):
            return httpx.Response(200, json=[])
        raise AssertionError(f"unexpected call {req.method} {p}")

    gh = GitHubAppClient("123", _rsa_pem(), http=httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(handler)))
    pr = gh.open_pr("https://github.com/acme/app", rep)
    assert pr.number == 12 and pr.branch.startswith("privtrace/autopilot-")
    assert not any("merge" in path for _, path in calls)
    assert ("PUT", "/repos/acme/app/pulls/12/merge") not in calls


def test_api_autopilot_rejects_zip_scans():
    from fastapi.testclient import TestClient
    from sqlalchemy.orm import sessionmaker

    from privtrace.api.main import create_app
    from privtrace.db.models import ScanRecord
    from privtrace.db.session import make_engine

    sm = sessionmaker(bind=make_engine("sqlite:///:memory:"), expire_on_commit=False)
    with sm() as s:
        s.add(ScanRecord(id="z1", source_type="zip", source_ref="u.zip", packs="dpdp-2023"))
        s.commit()
    c = TestClient(create_app(sessionmaker_=sm, run_inline=True))
    r = c.post("/api/scans/z1/autopilot", json={"top": 3})
    assert r.status_code == 400 and "privtrace autopilot" in r.json()["detail"]
