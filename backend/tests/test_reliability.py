"""Milestone 0: the API boots without its dependencies, probes report them, and AI errors are useful."""

import json
import logging

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from privtrace.ai.gateway import AIGateway
from privtrace.ai.schemas import FindingExplanation
from privtrace.api.main import create_app
from privtrace.db.session import make_engine


class FakeAPIError(Exception):
    """Shape of google.genai.errors.APIError: `.code` and `.message`."""

    def __init__(self, code: int, message: str):
        super().__init__(f"{code} {message}")
        self.code, self.message = code, message


class ScriptedTransport:
    model = "fake"

    def __init__(self, errors):
        self.errors = list(errors)
        self.calls = 0

    def generate_json(self, prompt, schema):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return json.dumps({"explanation": "x", "suggested_fix": "y", "suggested_diff": None})


def _sm():
    return sessionmaker(bind=make_engine("sqlite:///:memory:"), expire_on_commit=False)


def test_healthz_needs_no_dependencies():
    client = TestClient(create_app(sessionmaker_=None))
    for path in ("/healthz", "/live"):
        r = client.get(path)
        assert r.status_code == 200 and r.json()["status"] == "ok"


def test_readyz_reports_dependencies():
    client = TestClient(create_app(sessionmaker_=_sm()))
    r = client.get("/readyz")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ready"
    assert body["checks"]["database"]["ok"] is True
    assert body["checks"]["packs"]["count"] >= 5
    assert "configured" in body["checks"]["ai"]


def test_readyz_is_503_when_database_is_down():
    class DeadSession:
        def __enter__(self):
            raise ConnectionError("db unreachable")

        def __exit__(self, *a):
            return False

    client = TestClient(create_app(sessionmaker_=lambda: DeadSession()))  # type: ignore[arg-type]
    r = client.get("/ready")
    assert r.status_code == 503
    assert r.json()["checks"]["database"] == {"ok": False, "detail": "ConnectionError"}
    assert client.get("/healthz").status_code == 200  # liveness unaffected


def test_auth_error_stops_ai_for_the_rest_of_the_scan(caplog):
    t = ScriptedTransport([FakeAPIError(403, "Your billing account has an outstanding balance.")] * 5)
    gw = AIGateway(t, sleep=lambda s: None)
    with caplog.at_level(logging.WARNING, logger="privtrace.ai"):
        for _ in range(4):
            assert gw._send("explain this: SECRET-PROMPT-TEXT", FindingExplanation) is None
    assert t.calls == 1  # no retry per finding
    assert gw.disabled_reason and gw.disabled_reason.startswith("403")
    text = caplog.text
    assert "code=403" in text and "outstanding balance" in text
    assert "SECRET-PROMPT-TEXT" not in text  # never the prompt


def test_rate_limit_backs_off_then_succeeds():
    slept: list[float] = []
    t = ScriptedTransport([FakeAPIError(429, "Resource exhausted"), FakeAPIError(429, "Resource exhausted")])
    gw = AIGateway(t, sleep=slept.append)
    out = gw._send("prompt", FindingExplanation)
    assert isinstance(out, FindingExplanation)
    assert slept == [1.0, 2.0] and t.calls == 3 and gw.disabled_reason is None


def test_rate_limit_gives_up_after_max_retries():
    t = ScriptedTransport([FakeAPIError(429, "x")] * 10)
    gw = AIGateway(t, sleep=lambda s: None, max_retries=2)
    assert gw._send("prompt", FindingExplanation) is None
    assert t.calls == 3 and gw.disabled_reason is None  # transient: later findings may still try


def test_error_message_is_redacted():
    from privtrace.ai.gateway import error_info

    code, msg = error_info(FakeAPIError(400, "bad value fake.person@example.com in request"))
    assert code == 400 and "fake.person@example.com" not in msg
