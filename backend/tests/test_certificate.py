"""Milestone 2b: Erasure Proof Certificates (signing, refusal on FAIL, tamper detection, public verify)."""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from privtrace.verify.canary import StoreResult, VerifyReport, files_searcher
from privtrace.verify.certificate import CertificateRefused, issue_certificate, render_certificate_html
from privtrace.verify.signing import KmsSigner, LocalSigner, canonical, verify_signature


def passing_report() -> VerifyReport:
    return VerifyReport(app="demo-app-fixed", canary="ptcanary0123456789ab", user_id=1, results=[
        StoreResult(store="postgres (incl. pgvector tables)", found_before_delete=True, found_after_delete=False, status="PASS",
                    detail="present before delete, gone after"),
        StoreResult(store="redis", found_before_delete=True, found_after_delete=False, status="PASS", detail="present before delete, gone after"),
        StoreResult(store="logs", found_before_delete=False, found_after_delete=False, status="PASS", detail="canary never reached this store"),
    ])


@pytest.fixture()
def signer(tmp_path):
    return LocalSigner(tmp_path / "key.pem")


def test_certificate_is_signed_and_has_no_canary(signer):
    cert = issue_certificate(passing_report(), signer, repo="github.com/acme/app", commit_sha="abc123")
    assert cert.signature_valid()
    raw = cert.model_dump_json()
    assert "ptcanary0123456789ab" not in raw  # only its hash
    assert cert.result == "PASS" and len(cert.stores) == 3 and cert.key_kind == "local"
    assert "not legal advice" in cert.disclaimer
    assert all(s.method for s in cert.stores)


def test_tampering_breaks_the_signature(signer):
    cert = issue_certificate(passing_report(), signer, repo="r", commit_sha="abc")
    forged = cert.model_copy(update={"commit_sha": "def"})
    assert not forged.signature_valid()
    swapped = cert.model_copy(update={"public_key_pem": LocalSigner(signer_path_other()).public_key_pem()})
    assert not swapped.signature_valid()


def signer_path_other():
    import tempfile
    from pathlib import Path

    return Path(tempfile.mkdtemp()) / "other.pem"


def test_no_certificate_when_any_store_fails(signer):
    rep = passing_report()
    rep.results[1].status = "FAIL"
    with pytest.raises(CertificateRefused, match="redis"):
        issue_certificate(rep, signer, repo="r", commit_sha=None)


def test_signature_verifies_with_standard_tools(signer):
    cert = issue_certificate(passing_report(), signer, repo="r", commit_sha="abc")
    payload = canonical(json.loads(cert.model_dump_json(exclude={"signature"})))
    assert verify_signature(cert.public_key_pem, payload, base64.b64decode(cert.signature))


def test_html_page_shows_result_and_dev_key_warning(signer):
    html = render_certificate_html(issue_certificate(passing_report(), signer, repo="r", commit_sha="abc"), trusted=True)
    assert "deletion verified" in html and "valid" in html and "development key" in html


def test_kms_signer_uses_rest_api_and_verifies():
    """KMS is mocked: the fake session signs with a local key, as Cloud KMS would with its own."""
    import tempfile
    from pathlib import Path

    local = LocalSigner(Path(tempfile.mkdtemp()) / "k.pem")

    class Resp:
        def __init__(self, body):
            self.body = body

        def raise_for_status(self):
            return None

        def json(self):
            return self.body

    class FakeSession:
        def __init__(self):
            self.urls = []

        def post(self, url, json, timeout):
            self.urls.append(url)
            assert url.endswith(":asymmetricSign") and "sha256" in json["digest"]
            return Resp({"signature": base64.b64encode(local.sign(FakeSession.data)).decode()})

        def get(self, url, timeout):
            self.urls.append(url)
            return Resp({"pem": local.public_key_pem(), "algorithm": "EC_SIGN_P256_SHA256"})

    version = "projects/p/locations/asia-south1/keyRings/r/cryptoKeys/certs/cryptoKeyVersions/1"
    sess = FakeSession()
    kms = KmsSigner(version, session=sess)

    orig_sign = kms.sign

    def sign(data: bytes) -> bytes:
        FakeSession.data = data
        return orig_sign(data)

    kms.sign = sign  # type: ignore[method-assign]
    cert = issue_certificate(passing_report(), kms, repo="r", commit_sha="abc")
    assert cert.key_kind == "kms" and cert.key_id == version and cert.signature_valid()
    assert any("cloudkms.googleapis.com/v1/" + version in u for u in sess.urls)


def test_files_searcher(tmp_path):
    (tmp_path / "uploads").mkdir()
    (tmp_path / "uploads" / "a.txt").write_text("hello ptcanaryXYZ")
    found, detail = files_searcher({"dir": str(tmp_path / "uploads")})("ptcanaryXYZ")
    assert found and "a.txt" in detail
    assert files_searcher({"dir": str(tmp_path / "uploads")})("other")[0] is False


def test_api_upload_and_public_verify_page(tmp_path, monkeypatch):
    from privtrace.api.main import create_app
    from privtrace.core.config import get_settings
    from privtrace.db.session import make_engine

    key = tmp_path / "server-key.pem"
    monkeypatch.setenv("PRIVTRACE_CI_TOKEN", "t0ken")
    monkeypatch.setenv("PRIVTRACE_SIGNING_KEY_FILE", str(key))
    get_settings.cache_clear()
    try:
        cert = issue_certificate(passing_report(), LocalSigner(key), repo="github.com/acme/app", commit_sha="abc")
        sm = sessionmaker(bind=make_engine("sqlite:///:memory:"), expire_on_commit=False)
        c = TestClient(create_app(sessionmaker_=sm))
        assert c.post("/api/certificates", content=cert.model_dump_json()).status_code == 401
        r = c.post("/api/certificates", content=cert.model_dump_json(), headers={"Authorization": "Bearer t0ken"})
        assert r.status_code == 201 and r.json()["url"].endswith(f"/verify/{cert.cert_id}")
        page = c.get(f"/verify/{cert.cert_id}")
        assert page.status_code == 200 and "trusted by this server" in page.text
        j = c.get(f"/api/certificates/{cert.cert_id}").json()
        assert j["verification"] == {"signature_valid": True, "trusted_key": True}
        # forged certificate: rejected on upload, flagged by the stateless verifier
        forged = cert.model_copy(update={"repo": "github.com/evil/app"}).model_dump_json()
        assert c.post("/api/certificates", content=forged, headers={"Authorization": "Bearer t0ken"}).status_code == 422
        assert c.post("/api/certificates/verify", content=forged).json()["signature_valid"] is False
        # a certificate signed by some other key is valid but not trusted
        other = issue_certificate(passing_report(), LocalSigner(tmp_path / "other.pem"), repo="r", commit_sha="x")
        assert c.post("/api/certificates", content=other.model_dump_json(), headers={"Authorization": "Bearer t0ken"}).status_code == 422
        assert c.get("/verify/ept_missing").status_code == 404
    finally:
        get_settings.cache_clear()
