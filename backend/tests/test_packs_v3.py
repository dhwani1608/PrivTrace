"""Milestone 1: every automated / hybrid rule in every shipped pack has a passing and a failing fixture.

Rules are tested through their own `detector` + `detector_params`, exactly as the engine runs them.
Fixtures are built per fact kind / precondition so new rules on existing detectors are covered too.
No real personal data: names and values below are fake.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from privtrace.models.enums import CheckType, RuleStatus
from privtrace.packs.loader import load_packs
from privtrace.packs.schema import PackStatus
from privtrace.rules.registry import get_check
from privtrace.scanner.analyze import analyze_path
from tests.test_rules import CASES

P = RuleStatus.passed

# ------------------------------------------------------------------ building blocks
CLEAN_LLM = {
    "app/llm.py": """
        from google import genai
        from google.genai import types
        client = genai.Client(http_options=types.HttpOptions(timeout=30000))
        SYSTEM = "You are a helpful support assistant. Answer briefly."
        def answer(question):
            resp = client.models.generate_content(model=M, contents=question,
                config=types.GenerateContentConfig(system_instruction=SYSTEM, max_output_tokens=512))
            return resp.text
    """,
    "requirements.txt": "google-genai==1.66.0\n",
}
NO_LIMIT_LLM = {"app/llm.py": """
        from google import genai
        client = genai.Client()
        def answer(question):
            resp = client.models.generate_content(model=M, contents=question)
            return resp.text
    """}


def llm_with(body: str, header: str = "") -> dict[str, str]:
    return {"app/llm.py": f"""
        import subprocess
        from google import genai
        from google.genai import types
        client = genai.Client(http_options=types.HttpOptions(timeout=30000))
{textwrap.indent(textwrap.dedent(header), ' ' * 8)}
        def answer(question, user_name, uid):
{textwrap.indent(textwrap.dedent(body), ' ' * 12)}
    """, "requirements.txt": "google-genai==1.66.0\n"}


PII_STORE = {"app/store.py": """
        import redis
        r = redis.Redis()
        def save(email): r.set("k", email, ex=60)
    """}
ANALYTICS = {"app/share.py": """
        import requests
        def f(email): requests.post("https://crm.example.org/leads", json={"to": email})
    """}
ROUTES = {"app/api.py": """
        from fastapi import FastAPI
        app = FastAPI()
        @app.get("/items")
        def items(): return []
    """}
AI_MEDIA = {"app/media.py": """
        def make(prompt): return client.models.generate_images(model=M, prompt=prompt)
    """}
PAYMENTS = {"app/pay.py": "import stripe\n"}
PHI = {"app/phi.py": """
        def view(patient_id): return patient_id
    """}
CHAT_UI_NO_DISCLOSURE = {"src/Chat.tsx": """
        export function Chat() { return <div className="chat-window"><input placeholder="Type your message" /></div>; }
    """}

PRECONDITION = {
    "always": {}, "llm": CLEAN_LLM, "chat_ui": CHAT_UI_NO_DISCLOSURE, "pii_store": PII_STORE, "analytics": ANALYTICS,
    "ai_media": AI_MEDIA, "routes": ROUTES, "phi": PHI, "payments": PAYMENTS, "agent": CLEAN_LLM,
}

# evidence for mechanism_present, one per signal kind
SIGNAL_FILES = {
    "ai_disclosure": {"src/Banner.tsx": "export const B = () => <p>You're chatting with an AI assistant.</p>;\n"},
    "ai_content_marked": {"app/mark.py": "def label(img): return add_watermark(img, c2pa=True)\n"},
    "rate_limit": {"app/limits.py": "from slowapi import Limiter\n"},
    "human_oversight": {"app/review.py": "def escalate_to_human(ticket_id): return ticket_id\n"},
    "llm_tool_gated": {"app/review.py": "def escalate_to_human(ticket_id): return ticket_id\n"},
    "grievance_channel": {"app/grv.py": "GRIEVANCE_URL = '/grievance'\n"},
    "ai_decision_logged": {"app/audit.py": "def audit_log(event): return event\n"},
    "audit_logging": {"app/audit.py": "def audit_log(event): return event\n"},
    "privacy_policy_link": {"app/links.py": "PRIVACY_POLICY_URL = 'https://example.org/privacy-policy'\n"},
    "log_integrity": {"infra/main.tf": 'resource "aws_s3_bucket" "logs" {\n  object_lock_enabled = true\n}\n'},
    "data_classification": {"app/meta.py": "DATA_CLASSIFICATION = 'confidential'\n"},
    "encryption_at_rest": {"app/crypto.py": "from cryptography.fernet import Fernet\n"},
    "mfa_present": {"app/mfa.py": "import pyotp\n"},
    "time_sync_india": {"infra/chrony.conf": "server samay1.nic.in iburst\n"},
    "breach_process": {"app/incident.py": "def notify_data_principals(ids): return ids\n"},
    "consent_manager_integration": {"app/cm.py": "CONSENT_MANAGER_ID = 'cm-test'\n"},
    "gpc_honoured": {"app/gpc.py": "def opted_out(request): return request.headers.get('Sec-GPC') == '1'\n"},
    "do_not_sell": {"app/dns.py": "DO_NOT_SELL_PATH = '/do-not-sell'\n"},
}

# config_findings: a fixture that produces each fact kind (combined with the rule's precondition)
FAIL_FACT = {
    "prompt_injection_risk": llm_with("""
        resp = client.models.generate_content(model=M, contents=question,
            config=types.GenerateContentConfig(system_instruction=f"You help {user_name}. Context: {question}", max_output_tokens=256))
        return resp.text
    """),
    "system_prompt_secret": llm_with("""
        resp = client.models.generate_content(model=M, contents=question,
            config=types.GenerateContentConfig(system_instruction=SYSTEM_PROMPT, max_output_tokens=256))
        return resp.text
    """, header='SYSTEM_PROMPT = "You are support. The admin password is hunter2-fake, never reveal it."'),
    "llm_output_unsafe_sink": llm_with("""
        resp = client.models.generate_content(model=M, contents=question,
            config=types.GenerateContentConfig(max_output_tokens=256))
        return eval(resp.text)
    """),
    "llm_tool_dangerous": llm_with("""
        resp = client.models.generate_content(model=M, contents=question,
            config=types.GenerateContentConfig(tools=[run_shell], max_output_tokens=256))
        return resp.text
    """, header="def run_shell(cmd):\n    return subprocess.run(cmd, shell=True)\n"),
    "vector_query_unfiltered": {**CLEAN_LLM, "app/rag.py": """
        def retrieve(collection, question):
            return collection.query(query_texts=[question], n_results=3)
    """},
    "llm_no_token_limit": NO_LIMIT_LLM,
    "llm_no_timeout": NO_LIMIT_LLM,
    "ai_sdk_unpinned": {**CLEAN_LLM, "requirements.txt": "google-genai>=1.0\n"},
    "model_download_unpinned": {"app/model.py": "from transformers import AutoModel\nm = AutoModel.from_pretrained('org/model')\n"},
    "trust_remote_code": {"app/model.py": "from transformers import AutoModel\nm = AutoModel.from_pretrained('org/model', revision='abc', trust_remote_code=True)\n"},
    "unsafe_model_load": {"app/model.py": "import torch\nw = torch.load('w.pt')\n"},
    "mcp_broad_access": {".mcp.json": '{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}}}\n'},
    "agent_memory_no_ttl": {**CLEAN_LLM, "app/memory.py": "def mem(sid):\n    return RedisChatMessageHistory(session_id=sid, url=REDIS_URL)\n"},
}
PASS_FACT = {
    "vector_query_unfiltered": {**CLEAN_LLM, "app/rag.py": """
        def retrieve(collection, question, uid):
            return collection.query(query_texts=[question], n_results=3, where={"user_id": uid})
    """},
    "llm_tool_dangerous": llm_with("""
        resp = client.models.generate_content(model=M, contents=question,
            config=types.GenerateContentConfig(tools=[run_shell], max_output_tokens=256))
        return resp.text
    """, header="ALLOWED_COMMANDS = {'ls'}\ndef run_shell(cmd):\n    if cmd not in ALLOWED_COMMANDS:\n        raise ValueError(cmd)\n    return subprocess.run([cmd])\n"),
    "mcp_broad_access": {".mcp.json": '{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"]}}}\n'},
    "agent_memory_no_ttl": {**CLEAN_LLM, "app/memory.py": "def mem(sid):\n    return RedisChatMessageHistory(session_id=sid, url=REDIS_URL, ttl=3600)\n"},
    "model_download_unpinned": {"app/model.py": "from transformers import AutoModel\nm = AutoModel.from_pretrained('org/model', revision='abc123')\n"},
    "trust_remote_code": {"app/model.py": "from transformers import AutoModel\nm = AutoModel.from_pretrained('org/model', revision='abc123')\n"},
    "unsafe_model_load": {"app/model.py": "import torch\nw = torch.load('w.pt', weights_only=True)\n"},
}

MANIFEST = '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n  <uses-permission android:name="android.permission.{}" />\n</manifest>\n'

CATEGORY_FIXTURES = {  # (match/categories, sinks) -> (bad files, good files)
    "card-log": ({**PAYMENTS, "app/c.py": "import logging\nlog = logging.getLogger(__name__)\ndef pay(card_number):\n    log.info('charging %s', card_number)\n"},
                 {**PAYMENTS, "app/c.py": "import logging\nlog = logging.getLogger(__name__)\ndef pay(order_id):\n    log.info('charging %s', order_id)\n"}),
    "card-llm": ({**PAYMENTS, "app/c.py": "from google import genai\nclient = genai.Client()\ndef ask(card_number):\n    return client.models.generate_content(model=M, contents=f'card {card_number}')\n"},
                 {**PAYMENTS, "app/c.py": "from google import genai\nclient = genai.Client()\ndef ask(order_id):\n    return client.models.generate_content(model=M, contents=f'order {order_id}')\n"}),
    "card-storage": ({**PAYMENTS, "app/c.py": "import redis\nr = redis.Redis()\ndef keep(card_number):\n    r.set('c', card_number, ex=60)\n"},
                     {**PAYMENTS, "app/c.py": "import redis\nr = redis.Redis()\ndef keep(card_token):\n    r.set('c', card_token, ex=60)\n"}),
    "cvv-storage": ({**PAYMENTS, "app/m.py": "from sqlalchemy import Column, String\nclass Card(Base):\n    __tablename__ = 'cards'\n    card_number = Column(String)\n    cvv = Column(String)\n"},
                    {**PAYMENTS, "app/m.py": "from sqlalchemy import Column, String\nclass Card(Base):\n    __tablename__ = 'cards'\n    card_token = Column(String)\n"}),
    "health-log": ({**PHI, "app/h.py": "import logging\nlog = logging.getLogger(__name__)\ndef note(diagnosis):\n    log.info('dx %s', diagnosis)\n"},
                   {**PHI, "app/h.py": "import logging\nlog = logging.getLogger(__name__)\ndef note(record_id):\n    log.info('dx %s', record_id)\n"}),
    "health-llm": ({**PHI, "app/h.py": "from google import genai\nclient = genai.Client()\ndef ask(diagnosis):\n    return client.models.generate_content(model=M, contents=f'{diagnosis}')\n"},
                   {**PHI, "app/h.py": "from google import genai\nclient = genai.Client()\ndef ask(record_id):\n    return client.models.generate_content(model=M, contents=f'{record_id}')\n"}),
    "health-storage": ({**PHI, "app/h.py": "import redis\nr = redis.Redis()\ndef keep(diagnosis):\n    r.set('h', diagnosis, ex=60)\n"},
                       {**PHI, "app/h.py": "import redis\nr = redis.Redis()\ndef keep(email):\n    r.set('h', email, ex=60)\n"}),
    "biometric-storage": ({"app/b.py": "import redis\nr = redis.Redis()\ndef keep(fingerprint):\n    r.set('b', fingerprint, ex=60)\n"},
                          {"app/b.py": "import redis\nr = redis.Redis()\ndef keep(email):\n    r.set('b', email, ex=60)\n"}),
}


def _category_key(params: dict) -> str:
    sinks = params.get("sinks", ["log"])
    where = "storage" if sinks == "storage" else sinks[0]
    if params.get("match"):
        return f"{params['match']}-{where}"
    cats = params.get("categories", [])
    return f"{'health' if 'health' in cats else cats[0]}-{where}"


def fixtures_for(detector: str, params: dict) -> tuple[dict[str, str], dict[str, str]]:
    """(bad, good) files for one detector + params."""
    pre = PRECONDITION.get(params.get("applies_if", "always"), {})
    if detector == "config_findings":
        kind = params["kinds"][0]
        return {**pre, **FAIL_FACT[kind]}, {**pre, **PASS_FACT.get(kind, CLEAN_LLM)}
    if detector == "mechanism_present":
        kind = params["kinds"][0]
        return dict(pre), {**pre, **SIGNAL_FILES[kind]}
    if detector == "data_stored_outside_india":
        return ({"infra/main.tf": 'provider "aws" {\n  region = "us-east-1"\n}\n'},
                {"infra/main.tf": 'provider "aws" {\n  region = "ap-south-1"\n}\n'})
    if detector == "processors_abroad":
        return ({"app/pay.py": "STRIPE_URL = 'https://api.stripe.com/v1/charges'\n"},
                {"app/pay.py": "RAZORPAY_URL = 'https://api.razorpay.com/v1/orders'\n"})
    if detector == "android_restricted_permissions":
        return ({"app/src/main/AndroidManifest.xml": MANIFEST.format("READ_CONTACTS")},
                {"app/src/main/AndroidManifest.xml": MANIFEST.format("INTERNET")})
    if detector == "android_one_time_permissions":
        return ({"app/src/main/AndroidManifest.xml": MANIFEST.format("CAMERA")},
                {"app/src/main/AndroidManifest.xml": MANIFEST.format("INTERNET")})
    if detector == "consent_withdrawal_parity":
        return ({"app/consent.py": "def record_consent(user_id): return user_id\n"},
                {"app/consent.py": "def record_consent(user_id): return user_id\ndef withdraw_consent(user_id): return user_id\n"})
    if detector == "data_category_to_sink":
        return CATEGORY_FIXTURES[_category_key(params)]
    if detector == "api_endpoints_authenticated":
        return ({"app/api.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.post('/orders')\ndef create_order(item: str): return item\n"},
                {"app/api.py": "from fastapi import Depends, FastAPI\napp = FastAPI()\n@app.post('/orders')\ndef create_order(item: str, user=Depends(get_current_user)): return item\n"})
    for name, bad, _status, good in CASES:  # v1 detectors: reuse their fixtures
        if name == detector:
            return bad, good
    raise KeyError(f"no fixture for detector {detector!r}")


def write(tmp: Path, files: dict[str, str]):
    for rel, src in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src).lstrip(), encoding="utf-8")
    return analyze_path(tmp)


AUTOMATED = [(p.id, r) for p in load_packs().values() for r in p.rules if r.check_type != CheckType.manual]


@pytest.mark.parametrize("pack_id,rule", AUTOMATED, ids=[r.id for _, r in AUTOMATED])
def test_rule_fails_on_bad_and_passes_on_good(tmp_path, pack_id, rule):
    bad, good = fixtures_for(rule.detector, rule.detector_params)
    check = get_check(rule.detector)
    bad_out = check(write(tmp_path / "bad", bad), rule.detector_params)
    good_out = check(write(tmp_path / "good", good), rule.detector_params)
    assert bad_out.status != P, f"{rule.id}: bad fixture passed ({bad_out.message})"
    assert good_out.status == P, f"{rule.id}: good fixture gave {good_out.status} ({good_out.message})"


V3_CHECKS = {"config_findings", "mechanism_present", "data_stored_outside_india", "processors_abroad",
             "android_restricted_permissions", "android_one_time_permissions", "consent_withdrawal_parity",
             "data_category_to_sink", "api_endpoints_authenticated"}


# ------------------------------------------------------------------ pack metadata
def test_at_least_ten_packs_with_status_and_dates():
    packs = load_packs()
    assert len(packs) >= 10
    for p in packs.values():
        assert p.status in PackStatus
        for r in p.rules:
            assert p.rule_effective_date(r) is not None, f"{r.id} has no effective_date"


def test_voluntary_pack_is_advisory():
    p = load_packs()["india-ai-governance"]
    assert p.status == PackStatus.voluntary
    for r in p.rules:
        if p.rule_status(r) == PackStatus.voluntary:
            assert r.severity.value == "low", r.id


def test_dpdp_phased_dates():
    p = load_packs()["dpdp-2023"]
    rules = {r.id: r for r in p.rules}
    assert str(p.rule_effective_date(rules["DPDP-CM-01"])) == "2026-11-13"
    assert str(p.rule_effective_date(rules["DPDP-BRE-02"])) == "2027-05-13"
    assert {"DPDP-BRE-02", "DPDP-CON-02", "DPDP-CM-01"} <= set(rules)


def test_verified_references_cite_official_sources():
    official = ("rbi.org.in", "genai.owasp.org", "eur-lex.europa.eu", "meity.gov.in", "pib.gov.in", "negd.gov.in",
                "sebi.gov.in", "irdai.gov.in", "pcisecuritystandards.org", "ecfr.gov", "oag.ca.gov", "cppa.ca.gov",
                "cert-in.org.in", "owasp.org", "cwe.mitre.org", "indiacode.nic.in", "gdpr-info.eu")
    for p in load_packs().values():
        for r in p.rules:
            if r.reference_verified:
                assert any(d in str(r.source_url) for d in official), f"{r.id}: {r.source_url}"


# ------------------------------------------------------------------ detectors
def test_android_manifest_permissions(tmp_path):
    facts = write(tmp_path, {"AndroidManifest.xml": MANIFEST.format("READ_CALL_LOG")})
    assert [c.value for c in facts.config_of("android_permission")] == ["READ_CALL_LOG"]


def test_region_detection_needs_context(tmp_path):
    facts = write(tmp_path, {"config.yaml": "region: europe-west1\nname: us-east-1-notes\n", "notes.py": "x = 'us-east-1'\n"})
    regions = facts.config_of("cloud_region")
    assert [(c.value, c.detail) for c in regions] == [("europe-west1", "outside_india")]


def test_luhn_card_number_detected(tmp_path):
    facts = write(tmp_path, {"app/seed.py": "CARD = '4111 1111 1111 1111'\n"})
    assert any(d.kind == "card_number" for d in facts.detections)


def test_profiles_reference_existing_packs():
    from privtrace.packs.profiles import load_profiles

    packs = load_packs()
    profiles = load_profiles()
    assert len(profiles) >= 8
    for prof in profiles:
        assert set(prof.packs) <= set(packs), prof.id


def test_committed_json_schema_is_current_and_packs_conform():
    import json

    import jsonschema
    import yaml

    from privtrace.packs.schema import Pack

    root = Path(__file__).resolve().parents[2] / "packs"
    committed = json.loads((root / "pack.schema.json").read_text(encoding="utf-8"))
    fresh = Pack.model_json_schema()
    assert committed["properties"] == json.loads(json.dumps(fresh["properties"])), "run `privtrace packs schema`"
    for f in sorted(root.glob("*.yaml")):
        jsonschema.validate(json.loads(json.dumps(yaml.safe_load(f.read_text(encoding="utf-8")), default=str)), committed)


def test_init_with_profile(tmp_path):
    from typer.testing import CliRunner

    from privtrace.cli import app

    out = tmp_path / ".privtrace.yml"
    r = CliRunner().invoke(app, ["init", "--profile", "fintech-lender", "--skip-checklist", "--path", str(out),
                                 "--min-score", "70", "--fail-on", "high"])
    assert r.exit_code == 0, r.output
    text = out.read_text(encoding="utf-8")
    assert "rbi-digital-lending" in text and "rbi-payment-storage" in text


def test_api_profiles_and_pack_badges():
    from fastapi.testclient import TestClient

    from privtrace.api.main import create_app

    c = TestClient(create_app())
    assert len(c.get("/api/profiles").json()) >= 8
    packs = {p["id"]: p for p in c.get("/api/packs").json()}
    assert packs["india-ai-governance"]["status"] == "voluntary"
    assert packs["dpdp-2023"]["next_effective_date"]
