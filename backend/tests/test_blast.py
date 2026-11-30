"""Milestone 5: Breach Blast Radius + Rule 7 breach-notice drafts."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from privtrace.ai.gateway import AIGateway
from privtrace.blast.notices import LABEL, NoticeDraft, breach_notices
from privtrace.blast.radius import DISCLAIMER, list_stores, simulate
from privtrace.db.models import ScanRecord
from privtrace.db.session import make_engine
from privtrace.scan import run_scan

FAKE_PAN = "ABCPE1234F"
APP = f'''
import logging
import redis
log = logging.getLogger(__name__)
r = redis.Redis()
OWNER_PAN = "{FAKE_PAN}"

def signup(email, pan_number, date_of_birth, password):
    log.info("signup %s %s %s", email, pan_number, date_of_birth)
    r.set("u", email)
'''


def _result(tmp_path, packs=("dpdp",)):
    (tmp_path / "app.py").write_text(APP)
    return run_scan(tmp_path, list(packs), prompts=False)[0]


def test_stores_and_blast_report(tmp_path):
    res = _result(tmp_path)
    stores = {s["id"]: s for s in list_stores(res)}
    log_id = next(i for i in stores if i.startswith("sink:log"))
    b = simulate(res, log_id)
    names = {f.name for f in b.fields}
    assert {"email", "pan_number", "date_of_birth"} <= names
    assert {"government_id", "children"} <= set(b.categories)
    assert b.writers and b.writers[0].locations[0].startswith("app.py:")
    assert any(r.rule_id == "DPDP-SEC-02" for r in b.rules)
    ids = {p.reference.split(";")[0] for p in b.penalties}
    assert {"DPDP Act 2023, s.8(5)", "DPDP Act 2023, s.8(6)", "DPDP Act 2023, s.9"} <= ids
    assert b.max_penalty_inr and b.max_penalty_inr >= 2500000000
    assert all(p.source_url.startswith("https://") for p in b.penalties)
    assert b.disclaimer == DISCLAIMER and "not a prediction" in DISCLAIMER
    best = b.suggestions[0]
    assert best.reduction > 0 and best.projected_score < b.exposure_score
    assert FAKE_PAN not in b.model_dump_json()


def test_unknown_store_raises(tmp_path):
    import pytest

    with pytest.raises(KeyError):
        simulate(_result(tmp_path), "sink:nope")


class TranslatingTransport:
    model = "fake-drafter"

    def __init__(self):
        self.prompts: list[str] = []

    def generate_json(self, prompt, schema, task="explain"):
        assert schema is NoticeDraft and task == "drafting"
        self.prompts.append(prompt)
        body = prompt.split("BODY:\n", 1)[1]
        return json.dumps({"subject": "[ORGANISATION NAME]: सूचना", "body": body.replace("Dear user", "प्रिय उपयोगकर्ता")})


def test_notices_english_template_and_translations_without_pii(tmp_path):
    b = simulate(_result(tmp_path), next(s["id"] for s in list_stores(_result(tmp_path)) if s["id"].startswith("sink:log")))
    t = TranslatingTransport()
    ns = breach_notices(b, ["en", "hi", "gu"], AIGateway(t))
    langs = {(n.audience, n.language) for n in ns.notices}
    assert langs == {(a, lang) for a in ("board", "data_principals") for lang in ("en", "hi", "gu")}
    for n in ns.notices:
        assert n.body.startswith(LABEL) and n.label == LABEL
    en = next(n for n in ns.notices if n.audience == "data_principals" and n.language == "en")
    for part in ("What happened", "What data was involved", "What this could mean", "What we have done", "What you can do", "Contact"):
        assert part in en.body
    assert "8(6)" in ns.reference and "Rule 7" in ns.reference
    assert all(FAKE_PAN not in p for p in t.prompts)  # leak test: no fixture PII in any drafting prompt
    assert all(FAKE_PAN not in n.body for n in ns.notices)


def test_notices_without_ai_explain_missing_languages(tmp_path):
    res = _result(tmp_path)
    b = simulate(res, list_stores(res)[0]["id"])
    ns = breach_notices(b, ["en", "gu"], None)
    assert {n.language for n in ns.notices} == {"en"} and "Gujarati" in ns.notes[0]


def test_api_blast_endpoints(tmp_path):
    res = _result(tmp_path, ("dpdp", "gdpr"))
    sm = sessionmaker(bind=make_engine("sqlite:///:memory:"), expire_on_commit=False)
    with sm() as s:
        s.add(ScanRecord(id="b1", source_type="zip", source_ref="x.zip", packs="dpdp-2023,gdpr-subset", status="done",
                         result_json=res.model_dump_json()))
        s.commit()
    c = TestClient(create_app_for(sm))
    stores = c.get("/api/scans/b1/stores").json()
    sid = stores[0]["id"]
    rep = c.get("/api/scans/b1/blast", params={"store": sid}).json()
    assert rep["penalties"] and any(p["framework"] == "GDPR" for p in rep["penalties"])
    notices = c.get("/api/scans/b1/breach-notices", params={"store": sid, "languages": "en"}).json()
    assert len(notices["notices"]) == 2 and notices["label"] == LABEL
    assert c.get("/api/scans/b1/blast", params={"store": "sink:missing"}).status_code == 404


def create_app_for(sm):
    from privtrace.api.main import create_app

    return create_app(sessionmaker_=sm)
