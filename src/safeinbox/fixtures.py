"""Regenerate the signed fixtures with fresh throwaway keys: python -m safeinbox.fixtures"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from .crypto import generate_age_identity, generate_signing_key, seal
from .skills import sign

SENDER = "amina@example.com"


def build(root: Path) -> None:
    keys = root / "demo_keys"
    keys.mkdir(parents=True, exist_ok=True)
    age_secret, age_public = generate_age_identity()
    sign_secret, sign_public = generate_signing_key()  # the sender's secret is never saved
    (keys / "age.key").write_bytes((age_secret + "\n").encode())
    (keys / "age.pub").write_bytes((age_public + "\n").encode())
    (keys / "keyring.json").write_bytes((json.dumps({SENDER: sign_public}, indent=2) + "\n").encode())
    for name in ("signed_legit", "signed_phishing"):
        plain = (root / "plain" / f"{name}.eml").read_bytes()
        env = seal(plain, SENDER, sign_secret, age_public, "2026-12-20T09:00:00+00:00")
        (root / f"{name}.eml.age").write_bytes((env.to_json() + "\n").encode())
    sign_skills(root)


def sign_skills(root: Path) -> None:
    secret, public = generate_signing_key()  # the publisher's secret is never saved
    (root / "demo_keys" / "publishers.json").write_bytes((json.dumps({"nakato-tools": public}, indent=2) + "\n").encode())
    for name in ("gift-list", "parcel-tracker-pro"):
        sign(root / "skills" / name, "nakato-tools", secret)


if __name__ == "__main__":
    build(Path(sys.argv[1] if len(sys.argv) > 1 else "fixtures"))
