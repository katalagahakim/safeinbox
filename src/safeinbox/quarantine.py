"""Quarantine store: an append-only JSONL log of what was held back, and why."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .models import TriageItem

# Reasons that arise before the scanner can run. Scanner codes live in scanner.py.
DECRYPT_FAILED = "DECRYPT_FAILED"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
MALFORMED = "MALFORMED"
OVERSIZED = "OVERSIZED"


class QuarantineStore:
    def __init__(self, directory: Path):
        self.log = directory / "quarantine.jsonl"
        directory.mkdir(parents=True, exist_ok=True)

    def add(self, item: TriageItem) -> None:
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "source": item.source,
            "sender": item.badge.sender,
            "badge": item.badge.label,
            "reasons": item.quarantine_codes,
            "hits": [h.to_dict() for h in item.scan.hits],
        }
        with self.log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def entries(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text("utf-8").splitlines()]
