"""Barriers 1 and 2 in order. Only what `wrapped()` returns may reach a model."""
from __future__ import annotations

from pathlib import Path

from . import quarantine as q
from .crypto import CryptoError, Envelope, open_envelope, verify_signature
from .mail import parse_email
from .models import TriageItem, TrustBadge, TrustStatus
from .quarantine import QuarantineStore
from .scanner import DEFAULT_URL_ALLOWLIST, scan
from .trust import Keyring, evaluate, unsigned_badge, wrap

MAX_BYTES = 2_000_000


class Pipeline:
    def __init__(self, age_identity: str, keyring: Keyring, store: QuarantineStore,
                 url_allowlist: tuple[str, ...] = DEFAULT_URL_ALLOWLIST, scanner=scan):
        self.age_identity = age_identity
        self.keyring = keyring
        self.store = store
        self.url_allowlist = url_allowlist
        self.scanner = scanner

    @classmethod
    def from_keys(cls, keys: Path, state: Path, extra_urls: tuple[str, ...] = ()) -> "Pipeline":
        identity = keys / "age.key"
        return cls(identity.read_text("utf-8").strip() if identity.exists() else "",
                   Keyring.load(keys / "keyring.json"), QuarantineStore(state),
                   DEFAULT_URL_ALLOWLIST + tuple(u.lower() for u in extra_urls))

    def process(self, raw: bytes, source: str) -> TriageItem:
        item = self._triage(raw, source)
        if item.quarantined:
            self.store.add(item)
        return item

    def process_dir(self, inbox: Path) -> list[TriageItem]:
        files = sorted(p for p in inbox.iterdir()
                       if p.is_file() and p.name.endswith((".eml", ".eml.age")))
        return [self.process(p.read_bytes(), p.name) for p in files]

    def _triage(self, raw: bytes, source: str) -> TriageItem:
        encrypted = source.endswith(".age")

        def held(code: str, sender: str = "unknown") -> TriageItem:
            badge = TrustBadge(TrustStatus.UNVERIFIED, sender, code.lower().replace("_", " "))
            return TriageItem(source, badge, encrypted, quarantine_codes=[code])

        if len(raw) > MAX_BYTES:
            return held(q.OVERSIZED)
        env: Envelope | None = None
        if encrypted:
            try:
                env = Envelope.from_json(raw)
            except CryptoError:
                return held(q.MALFORMED)
            if not verify_signature(env):  # altered in transit: do not even decrypt
                return held(q.SIGNATURE_INVALID, env.sender)
            try:
                raw = open_envelope(env, self.age_identity)
            except CryptoError:
                return held(q.DECRYPT_FAILED, env.sender)
        try:
            message = parse_email(raw, source)
        except Exception:  # hostile MIME must fail closed, whatever the parser raises
            return held(q.MALFORMED)
        badge = evaluate(env, message, self.keyring) if env else unsigned_badge(message)
        result = self.scanner(message.scan_surface, self.url_allowlist)
        return TriageItem(source, badge, encrypted, message, result, list(result.codes))


def wrapped(items: list[TriageItem]) -> list[str]:
    return [wrap(i.message, i.badge) for i in items if not i.quarantined and i.message]
