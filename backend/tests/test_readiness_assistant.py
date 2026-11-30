"""Milestone 7: readiness timeline, Ask PrivTrace (grounded answers), privacy notice generator."""

from __future__ import annotations

import json
from datetime import date

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from privtrace.ai.gateway import AIGateway
from privtrace.assistant import ScanTools, ask
from privtrace.autopilot.agent import StepResult, ToolCall
from privtrace.blast.notices import LABEL
from privtrace.db.models import ScanRecord
from privtrace.db.session import make_engine
from privtrace.privacy_notice import generate
from privtrace.readiness import readiness
from privtrace.scan import run_scan

FAKE_AADHAAR_OWNER = "fake.owner@example.com"
APP = f'''
import logging
from google import genai
log = logging.getLogger(__name__)
client = genai.Client()
OWNER = "{FAKE_AADHAAR_OWNER}"

def kyc(email, aadhaar_number):
    log.info("kyc %s %s", email, aadhaar_number)
    return client.models.generate_content(model=M, contents=f"check {{aadhaar_number}}")
'''


def _res(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    return run_scan(tmp_path, ["dpdp", "security"], prompts=False)[0]


def test_readiness_countdown_is_computed_from_today(tmp_path):
    res = _res(tmp_path)
    a = readiness(res, today=date(2026, 12, 1))
    b = readiness(res, today=date(2027, 1, 1))
    dpdp_a = next(d for d in a["deadlines"] if d["pack_id"] == "dpdp-2023")
    dpdp_b = next(d for d in b["deadlines"] if d["pack_id"] == "dpdp-2023")
    assert dpdp_a["date"] == "2027-05-13" and dpdp_a["days_left"] == (date(2027, 5, 13) - date(2026, 12, 1)).days
    assert dpdp_a["days_left"] - dpdp_b["days_left"] == 31
    may = next(g for g in a["groups"] if g["date"] == "2027-05-13")
    assert any(x["rule_id"] == "DPDP-SEC-02" for x in may["failed"]) and may["in_force"] is False
    assert readiness(res, today=date(2027, 6, 1))["deadlines"] == []  # nothing upcoming after the date


class Scripted:
    model = "fake-assistant"

    def __init__(self, steps):
        self.steps = list(steps)
        self.sent: list[str] = []

    def start(self, system, task):
        self.sent += [system, task]

    def step(self, results):
        self.sent += [json.dumps(r) for _, r in results]
        return self.steps.pop(0)


def test_ask_answers_with_grounded_citations_and_no_pii(tmp_path):
    res = _res(tmp_path)
    loc = next(e for r in res.results if r.rule_id == "DPDP-SEC-02" for e in r.evidence)
    m = Scripted([
        StepResult(calls=[ToolCall("get_flows", {"field": "aadhaar"})]),
        StepResult(calls=[ToolCall("get_findings", {"rule": "DPDP-SEC-02"})]),
        StepResult(calls=[], text=f"Aadhaar is logged [{loc.file}:{loc.line}] and sent to the LLM [DPDP-SEC-02] [app.py:999]."),
    ])
    out = ask(res, "Where does Aadhaar go?", m)
    assert f"{loc.file}:{loc.line}" in out["citations"] and "DPDP-SEC-02" in out["citations"]
    assert "[app.py:999]" not in out["answer"] and "Removed unsupported citations" in out["answer"]
    assert out["tools_used"] == ["get_flows", "get_findings"]
    assert FAKE_AADHAAR_OWNER not in "\n".join(m.sent)


def test_ask_flags_ungrounded_answers(tmp_path):
    out = ask(_res(tmp_path), "Is everything fine?", Scripted([StepResult(calls=[], text="Yes, all good.")]))
    assert "treat it as unverified" in out["answer"] and out["citations"] == []


def test_tools_cover_deadlines_stores_and_snippets(tmp_path):
    t = ScanTools(_res(tmp_path))
    due = t.get_findings(due_by="2027-05-31")
    assert any(x["rule_id"] == "DPDP-SEC-02" for x in due["results"])
    assert t.get_store_contents_summary("log")["fields"]
    assert t.get_store_contents_summary("mainframe")["note"] == "no such store in the scan"
    assert "note" in t.get_redacted_snippet("nope.py")


class Translator:
    model = "fake"

    def generate_json(self, prompt, schema, task="explain"):
        body = prompt.split("BODY:\n", 1)[1]
        return json.dumps({"subject": "गोपनीयता सूचना", "body": body})


def test_privacy_notice_from_data_flow_with_mismatches(tmp_path):
    res = _res(tmp_path)
    out = generate(res, ["en", "hi", "gu"], existing_notice="We collect your email to send receipts. Contact us at [x].",
                   ai=AIGateway(Translator()))
    en = out.notices[0].body
    assert en.startswith(LABEL) and "Government identifiers" in en and "AI model provider" in en
    assert "withdraw consent" in en and "Data Protection Board" in en
    assert {n.language for n in out.notices} == {"en", "hi", "gu"}
    joined = " ".join(out.mismatches)
    assert "Government identifiers" in joined and "withdraw" in joined and "Board" in joined
    assert FAKE_AADHAAR_OWNER not in json.dumps(out.model_dump())


def test_api_readiness_and_notice(tmp_path):
    from privtrace.api.main import create_app

    res = _res(tmp_path)
    sm = sessionmaker(bind=make_engine("sqlite:///:memory:"), expire_on_commit=False)
    with sm() as s:
        s.add(ScanRecord(id="r1", source_type="zip", source_ref="x.zip", packs="dpdp-2023", status="done", result_json=res.model_dump_json()))
        s.commit()
    c = TestClient(create_app(sessionmaker_=sm))
    assert c.get("/api/scans/r1/readiness").json()["deadlines"]
    n = c.post("/api/scans/r1/privacy-notice", json={"languages": ["en"]}).json()
    assert n["notices"][0]["language"] == "en" and n["label"] == LABEL
