from pathlib import Path

import pytest

from safeinbox import crypto
from safeinbox.trust import Keyring

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
POLICY = ROOT / "policies" / "openshell_policy.yaml"

EML = (b"From: Amina <amina@example.com>\nSubject: Lunch\nDate: today\n"
       b"Content-Type: text/plain; charset=utf-8\n\nLunch at one?\n")


class Keys:
    def __init__(self):
        self.age_secret, self.age_public = crypto.generate_age_identity()
        self.sign_secret, self.sign_public = crypto.generate_signing_key()
        self.keyring = Keyring({"amina@example.com": self.sign_public})

    def seal(self, raw=EML, sender="amina@example.com"):
        return crypto.seal(raw, sender, self.sign_secret, self.age_public)


@pytest.fixture
def keys():
    return Keys()
