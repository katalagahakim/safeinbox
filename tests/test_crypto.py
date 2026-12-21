import base64
import dataclasses

import pytest

from conftest import EML
from safeinbox import crypto


def test_round_trip(keys):
    env = crypto.Envelope.from_json(keys.seal().to_json())
    assert crypto.verify_signature(env)
    assert crypto.open_envelope(env, keys.age_secret) == EML


def test_plaintext_is_not_in_envelope(keys):
    env = keys.seal()
    assert b"Lunch" not in base64.b64decode(env.message)


@pytest.mark.parametrize("field,value", [
    ("sender", "boss@example.com"), ("timestamp", "2030-01-01"), ("message", "AAAA"),
    ("signature", "not base64!"), ("public_key", "zz")])
def test_any_tampered_field_breaks_signature(keys, field, value):
    assert not crypto.verify_signature(dataclasses.replace(keys.seal(), **{field: value}))


def test_wrong_identity_cannot_decrypt(keys):
    other, _ = crypto.generate_age_identity()
    with pytest.raises(crypto.CryptoError):
        crypto.open_envelope(keys.seal(), other)


@pytest.mark.parametrize("raw", ["", "[]", "{}", '{"from": 1}', "not json"])
def test_malformed_envelope(raw):
    with pytest.raises(crypto.CryptoError):
        crypto.Envelope.from_json(raw)


# BARRIER DISABLED: if verify_signature() just returned True, the tampered envelope below would
# be accepted as Amina's. Uncomment to watch the attack succeed.
#
# def test_barrier_disabled_tampering_succeeds(keys, monkeypatch):
#     monkeypatch.setattr(crypto, "verify_signature", lambda env: True)
#     assert crypto.verify_signature(dataclasses.replace(keys.seal(), message="AAAA"))
