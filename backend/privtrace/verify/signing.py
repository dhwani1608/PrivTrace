"""ECDSA P-256 / SHA-256 signing for Erasure Proof Certificates.

- `KmsSigner`: Cloud KMS asymmetric key (algorithm EC_SIGN_P256_SHA256) via the REST API with
  Application Default Credentials. The private key never leaves KMS.
- `LocalSigner`: a PEM key on disk for development (generated on first use). Certificates say
  which key signed them, and the public verifier marks local-key certificates as "dev key".

Signatures are DER-encoded ECDSA over SHA-256 of the canonical JSON payload, so anyone can verify a
certificate with the embedded public key and standard tools (openssl, cryptography).
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ALGORITHM = "ECDSA_P256_SHA256"


def canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


class Signer(Protocol):
    key_id: str
    kind: str  # "kms" | "local"

    def sign(self, data: bytes) -> bytes: ...
    def public_key_pem(self) -> str: ...


class LocalSigner:
    kind = "local"

    def __init__(self, path: Path):
        if path.exists():
            self._key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._key = ec.generate_private_key(ec.SECP256R1())
            path.write_bytes(self._key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
            try:
                path.chmod(0o600)
            except OSError:  # pragma: no cover - Windows
                pass
        self.key_id = "local:" + hashlib.sha256(self.public_key_pem().encode()).hexdigest()[:16]

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data, ec.ECDSA(hashes.SHA256()))  # type: ignore[union-attr,call-arg]

    def public_key_pem(self) -> str:
        return self._key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()


class KmsSigner:
    """`version` = projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<n>."""

    kind = "kms"
    BASE = "https://cloudkms.googleapis.com/v1/"

    def __init__(self, version: str, session: Any = None):
        self.key_id = version
        if session is None:
            import google.auth
            from google.auth.transport.requests import AuthorizedSession

            creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            session = AuthorizedSession(creds)
        self.session = session
        self._pem: str | None = None

    def sign(self, data: bytes) -> bytes:
        digest = base64.b64encode(hashlib.sha256(data).digest()).decode()
        r = self.session.post(f"{self.BASE}{self.key_id}:asymmetricSign", json={"digest": {"sha256": digest}}, timeout=30)
        r.raise_for_status()
        return base64.b64decode(r.json()["signature"])

    def public_key_pem(self) -> str:
        if self._pem is None:
            r = self.session.get(f"{self.BASE}{self.key_id}/publicKey", timeout=30)
            r.raise_for_status()
            body = r.json()
            if body.get("algorithm") not in (None, "EC_SIGN_P256_SHA256"):
                raise ValueError(f"KMS key algorithm must be EC_SIGN_P256_SHA256, got {body.get('algorithm')}")
            self._pem = body["pem"]
        return self._pem


def signer_from_settings() -> Signer:
    from privtrace.core.config import get_settings

    s = get_settings()
    if s.kms_key_version:
        return KmsSigner(s.kms_key_version)
    return LocalSigner(s.signing_key_file)


def verify_signature(public_key_pem: str, data: bytes, signature: bytes) -> bool:
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode())
        key.verify(signature, data, ec.ECDSA(hashes.SHA256()))  # type: ignore[union-attr,call-arg]
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
