"""age (X25519) encryption and Ed25519 signatures in OpenFused's envelope format.

The envelope mirrors openfused 0.5.4 (`dist/crypto.js`): a JSON object with
`from`, `timestamp`, `message`, `signature` (base64), `publicKey` (hex) and
`encrypted`. The signature covers `from \\n timestamp \\n message`, and `message`
is the base64 age ciphertext, i.e. encrypt-then-sign.
"""
from __future__ import annotations

import base64
import binascii
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

import pyrage
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey


class CryptoError(Exception):
    """Decryption failed or an envelope is malformed."""


@dataclass(frozen=True)
class Envelope:
    sender: str
    timestamp: str
    message: str
    signature: str
    public_key: str
    encrypted: bool

    def signed_bytes(self) -> bytes:
        return f"{self.sender}\n{self.timestamp}\n{self.message}".encode()

    def to_json(self) -> str:
        d = asdict(self)
        return json.dumps({"from": d["sender"], "timestamp": d["timestamp"],
                           "message": d["message"], "signature": d["signature"],
                           "publicKey": d["public_key"], "encrypted": d["encrypted"]}, indent=2)

    @classmethod
    def from_json(cls, raw: str | bytes) -> "Envelope":
        try:
            d = json.loads(raw)
            fields = [d["from"], d["timestamp"], d["message"], d["signature"], d["publicKey"]]
            if not all(isinstance(f, str) for f in fields):
                raise TypeError("envelope fields must be strings")
            return cls(*fields, encrypted=d.get("encrypted") is True)
        except (ValueError, KeyError, TypeError) as exc:
            raise CryptoError(f"malformed envelope: {exc}") from exc


def generate_age_identity() -> tuple[str, str]:
    """Return (secret identity, public recipient)."""
    ident = pyrage.x25519.Identity.generate()
    return str(ident), str(ident.to_public())


def generate_signing_key() -> tuple[str, str]:
    """Return (secret seed hex, public key hex)."""
    key = SigningKey.generate()
    return key.encode().hex(), key.verify_key.encode().hex()


def seal(plaintext: bytes, sender: str, signing_key_hex: str, age_recipient: str,
         timestamp: str | None = None) -> Envelope:
    """Encrypt to the recipient, then sign the ciphertext."""
    recipient = pyrage.x25519.Recipient.from_str(age_recipient)
    body = base64.b64encode(pyrage.encrypt(plaintext, [recipient])).decode()
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    key = SigningKey(bytes.fromhex(signing_key_hex))
    unsigned = Envelope(sender, ts, body, "", key.verify_key.encode().hex(), True)
    sig = base64.b64encode(key.sign(unsigned.signed_bytes()).signature).decode()
    return Envelope(sender, ts, body, sig, unsigned.public_key, True)


def verify_signature(env: Envelope) -> bool:
    """True when the signature matches the envelope's OWN key. Says nothing about trust."""
    try:
        VerifyKey(bytes.fromhex(env.public_key.strip())).verify(
            env.signed_bytes(), base64.b64decode(env.signature, validate=True))
        return True
    except (BadSignatureError, ValueError, TypeError, binascii.Error):
        return False


def open_envelope(env: Envelope, age_identity: str) -> bytes:
    if not env.encrypted:
        return env.message.encode()
    try:
        identity = pyrage.x25519.Identity.from_str(age_identity.strip())
        return pyrage.decrypt(base64.b64decode(env.message, validate=True), [identity])
    except Exception as exc:  # pyrage raises several unrelated exception types
        raise CryptoError(f"decryption failed: {exc}") from exc
