"""Erasure Proof Certificate: a signed, publicly verifiable record that a runtime deletion test passed.

Issued only when every store PASSES. Contains no personal data: the canary (a random fake value) is
stored only as a SHA-256 hash, and the evidence bundle is summarised by its hash.
"""

from __future__ import annotations

import base64
import hashlib
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, select_autoescape
from pydantic import BaseModel, Field

from privtrace import DISCLAIMER, __version__
from privtrace.verify.canary import VerifyConfig, VerifyReport
from privtrace.verify.signing import ALGORITHM, Signer, canonical, verify_signature

METHODS = {
    "postgres": "SQL LIKE search of every text/varchar/json column in every non-system schema (includes pgvector document tables)",
    "redis": "SCAN of every key; key names and string/hash/list/set/zset values searched",
    "logs": "full-text search of the application's log output",
    "files": "full-text search of every file under the configured storage directory",
}


class StoreCheck(BaseModel):
    store: str
    method: str
    result: str  # PASS | FAIL | ERROR
    found_before_delete: bool | None = None
    detail: str = ""


class ErasureCertificate(BaseModel):
    cert_id: str
    version: str = "1"
    issued_at: datetime
    issuer: str = f"PrivTrace {__version__}"
    repo: str
    commit_sha: str | None = None
    app: str
    test: str = ("A unique fake canary user was created through the app's API, its data spread by normal "
                 "activity, the app's own deletion endpoint was called, and every store below was searched "
                 "for the canary before and after deletion.")
    stores: list[StoreCheck]
    result: str = "PASS"
    canary_sha256: str
    evidence_sha256: str
    disclaimer: str = DISCLAIMER
    key_id: str
    key_kind: str  # kms | local
    algorithm: str = ALGORITHM
    public_key_pem: str
    signature: str = Field(default="", description="base64 DER ECDSA signature over the canonical payload")

    def payload(self) -> dict:
        return self.model_dump(mode="json", exclude={"signature"})

    def signature_valid(self) -> bool:
        try:
            return verify_signature(self.public_key_pem, canonical(self.payload()), base64.b64decode(self.signature))
        except ValueError:
            return False


class CertificateRefused(ValueError):
    pass


def git_commit(path: Path) -> str | None:
    try:
        r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True, timeout=10)
        return r.stdout.strip() or None if r.returncode == 0 else None
    except OSError:
        return None


def evidence_bundle(report: VerifyReport, cfg: VerifyConfig | None) -> dict:
    return {
        "app": report.app,
        "canary_sha256": hashlib.sha256(report.canary.encode()).hexdigest(),
        "user_id_present": report.user_id is not None,
        "results": [r.model_dump() for r in report.results],
        "steps": None if cfg is None else {"signup": cfg.signup.path, "activity": [s.path for s in cfg.activity],
                                           "delete": f"{cfg.delete.method} {cfg.delete.path}"},
    }


def issue_certificate(report: VerifyReport, signer: Signer, *, repo: str, commit_sha: str | None,
                      cfg: VerifyConfig | None = None, now: datetime | None = None) -> ErasureCertificate:
    if not report.passed:
        failing = [r.store for r in report.results if r.status != "PASS"]
        raise CertificateRefused("verification did not pass" + (f" ({', '.join(failing)})" if failing else f": {report.error}"))
    bundle = evidence_bundle(report, cfg)
    cert = ErasureCertificate(
        cert_id="ept_" + uuid.uuid4().hex[:20],
        issued_at=(now or datetime.now(UTC)).replace(microsecond=0),
        repo=repo, commit_sha=commit_sha, app=report.app,
        stores=[StoreCheck(store=r.store, method=next((m for k, m in METHODS.items() if r.store.startswith(k)), "search"),
                           result=r.status, found_before_delete=r.found_before_delete, detail=r.detail) for r in report.results],
        canary_sha256=bundle["canary_sha256"],
        evidence_sha256=hashlib.sha256(canonical(bundle)).hexdigest(),
        key_id=signer.key_id, key_kind=signer.kind, public_key_pem=signer.public_key_pem(),
    )
    cert.signature = base64.b64encode(signer.sign(canonical(cert.payload()))).decode()
    return cert


_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Erasure Proof Certificate {{ c.cert_id }}</title>
<style>
 body{font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;background:#0b0d10;color:#e7e9ee;margin:0;padding:32px}
 main{max-width:860px;margin:auto;background:#12161b;border:1px solid #232a33;border-radius:18px;padding:32px}
 h1{margin:0 0 4px;font-size:26px} .muted{color:#98a2b3} .ok{color:#b8f74a} .bad{color:#ff6b81}
 .badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;font-size:13px}
 .pass{background:#b8f74a;color:#0b0d10} .fail{background:#ff6b81;color:#0b0d10} .warn{background:#ffd166;color:#0b0d10}
 table{width:100%;border-collapse:collapse;margin:16px 0} td,th{text-align:left;padding:8px;border-bottom:1px solid #232a33;vertical-align:top}
 code,pre{font:12px/1.5 ui-monospace,Consolas,monospace;word-break:break-all} pre{background:#0b0d10;padding:12px;border-radius:10px;white-space:pre-wrap}
 footer{margin-top:24px;font-size:12px}
</style></head><body><main>
<div class="muted">PrivTrace · Erasure Proof Certificate</div>
<h1>{{ c.app }} — deletion verified</h1>
<p><span class="badge {{ 'pass' if c.result == 'PASS' else 'fail' }}">{{ c.result }}</span>
 &nbsp;Signature: {% if valid %}<span class="ok">valid</span>{% else %}<span class="bad">INVALID</span>{% endif %}
 {% if c.key_kind == 'local' %}&nbsp;<span class="badge warn">development key</span>{% endif %}
 {% if trusted is not none %}&nbsp;· key {{ 'trusted by this server' if trusted else 'not recognised by this server' }}{% endif %}</p>
<table>
 <tr><th>Certificate</th><td><code>{{ c.cert_id }}</code></td></tr>
 <tr><th>Repository</th><td>{{ c.repo }}</td></tr>
 <tr><th>Commit</th><td><code>{{ c.commit_sha or 'not recorded' }}</code></td></tr>
 <tr><th>Issued</th><td>{{ c.issued_at }} (UTC) by {{ c.issuer }}</td></tr>
 <tr><th>Test</th><td>{{ c.test }}</td></tr>
</table>
<h2>Stores checked</h2>
<table><tr><th>Store</th><th>Method</th><th>Result</th><th>Detail</th></tr>
{% for s in c.stores %}<tr><td>{{ s.store }}</td><td class="muted">{{ s.method }}</td>
<td class="{{ 'ok' if s.result == 'PASS' else 'bad' }}">{{ s.result }}</td><td>{{ s.detail }}</td></tr>{% endfor %}</table>
<h2>Evidence and signature</h2>
<table>
 <tr><th>Evidence bundle SHA-256</th><td><code>{{ c.evidence_sha256 }}</code></td></tr>
 <tr><th>Canary SHA-256</th><td><code>{{ c.canary_sha256 }}</code></td></tr>
 <tr><th>Algorithm</th><td>{{ c.algorithm }} ({{ 'Cloud KMS' if c.key_kind == 'kms' else 'local development key' }})</td></tr>
 <tr><th>Key</th><td><code>{{ c.key_id }}</code></td></tr>
</table>
<details><summary>Public key and signature</summary><pre>{{ c.public_key_pem }}</pre><pre>{{ c.signature }}</pre></details>
<p class="muted">Verify independently: the signature is ECDSA P-256/SHA-256 (DER, base64) over the certificate JSON
without the <code>signature</code> field, serialised with sorted keys and no whitespace.
JSON: <a href="{{ json_url }}" style="color:#b8f74a">{{ json_url }}</a></p>
<footer class="muted">{{ c.disclaimer }} This certificate records the result of an automated test at the commit above;
it is engineering evidence, not a legal determination.</footer>
</main></body></html>"""


def render_certificate_html(cert: ErasureCertificate, *, trusted: bool | None = None, json_url: str = "") -> str:
    env = Environment(autoescape=select_autoescape(default=True))
    return env.from_string(_TEMPLATE).render(c=cert, valid=cert.signature_valid(), trusted=trusted, json_url=json_url)
