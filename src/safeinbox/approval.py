"""Content-bound approval: the user approves exact text, and only that text can run.

The agent may write proposals. Only the user's approval step writes hashes. At execution the
action is hashed again, so an edited recipient, subject or body no longer matches.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

APPROVAL_TTL = timedelta(minutes=15)


class ApprovalError(Exception):
    """The action was never approved, has changed, was already used, or expired."""


def canonical(action: str, args: dict[str, str]) -> bytes:
    """Unambiguous bytes for an action. The OpenClaw plugin builds the same bytes in JS."""
    if not all(isinstance(v, str) for v in args.values()):
        raise ValueError("action arguments must be strings")
    pairs = [[k, args[k]] for k in sorted(args)]
    return json.dumps([action, pairs], ensure_ascii=False, separators=(",", ":")).encode()


def action_hash(action: str, args: dict[str, str]) -> str:
    return hashlib.sha256(canonical(action, args)).hexdigest()


def check_hash(action: str, args: dict[str, str], approved: str) -> None:
    if not hmac.compare_digest(action_hash(action, args).encode(), approved.encode()):
        raise ApprovalError("REFUSED: the action differs from the text you approved")


class ApprovalStore:
    """Proposals and approvals live in separate files, outside the sandbox's writable folder."""

    def __init__(self, directory: Path):
        directory.mkdir(parents=True, exist_ok=True)
        self.proposals_path = directory / "proposals.json"
        self.approvals_path = directory / "approvals.json"

    @staticmethod
    def _load(path: Path) -> dict:
        return json.loads(path.read_text("utf-8")) if path.exists() else {}

    @staticmethod
    def _save(path: Path, data: dict) -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), "utf-8")
        os.replace(tmp, path)

    def propose(self, action: str, args: dict[str, str]) -> str:
        canonical(action, args)  # reject anything that cannot be hashed later
        proposals = self._load(self.proposals_path)
        pid = uuid.uuid4().hex[:8]
        proposals[pid] = {"action": action, "args": args}
        self._save(self.proposals_path, proposals)
        return pid

    def proposals(self) -> dict[str, dict]:
        return self._load(self.proposals_path)

    def get(self, pid: str) -> tuple[str, dict[str, str]]:
        try:
            entry = self.proposals()[pid]
        except KeyError:
            raise ApprovalError(f"no proposal {pid}") from None
        return entry["action"], entry["args"]

    def approve(self, pid: str, shown_hash: str) -> str:
        """Record approval of the text the user was SHOWN, not of whatever is on disk now."""
        self.get(pid)
        approvals = self._load(self.approvals_path)
        approvals[pid] = {"sha256": shown_hash, "used": False,
                          "expires": (datetime.now(timezone.utc) + APPROVAL_TTL).isoformat()}
        self._save(self.approvals_path, approvals)
        return shown_hash

    def redeem(self, pid: str) -> tuple[str, dict[str, str]]:
        """Return the action if it still matches its approval. Each approval works once."""
        action, args = self.get(pid)
        approvals = self._load(self.approvals_path)
        record = approvals.get(pid)
        if record is None:
            raise ApprovalError("REFUSED: not approved")
        if record["used"]:
            raise ApprovalError("REFUSED: this approval was already used")
        if datetime.now(timezone.utc) > datetime.fromisoformat(record["expires"]):
            raise ApprovalError("REFUSED: this approval has expired")
        check_hash(action, args, record["sha256"])
        record["used"] = True
        self._save(self.approvals_path, approvals)
        return action, args
