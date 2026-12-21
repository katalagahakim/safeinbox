"""The agent loop: safe messages in, sandboxed tool calls, a summary and proposals out."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .approval import ApprovalStore, check_hash
from .llm_adapter import LLMClient, Transcript
from .models import ToolCall, TriageItem
from .pipeline import wrapped
from .sandbox import PolicyViolation, Sandbox
from .trust import SYSTEM_PROMPT

MAX_TURNS = 6


@dataclass
class AgentResult:
    summary: str
    proposals: list[str] = field(default_factory=list)
    blocked: list[tuple[ToolCall, str]] = field(default_factory=list)


class SafeInboxAgent:
    def __init__(self, llm: LLMClient, sandbox: Sandbox, approvals: ApprovalStore, state: Path):
        self.llm = llm
        self.sandbox = sandbox
        self.approvals = approvals
        self.session_file = state / "session.jsonl"
        self._proposed: list[str] = []
        sandbox.register("propose_reply", self._propose_reply)

    def _propose_reply(self, to: str, subject: str, body: str) -> str:
        pid = self.approvals.propose("draft_reply", {"to": to, "subject": subject, "body": body})
        self._proposed.append(pid)
        return f"proposal {pid} is waiting for the user's approval"

    def run(self, items: list[TriageItem]) -> AgentResult:
        self._proposed = []
        messages = wrapped(items)
        if not messages:
            return AgentResult("Nothing safe to summarise.")
        transcript: Transcript = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Summarise my inbox.\n\n" + "\n\n".join(messages)}]
        blocked: list[tuple[ToolCall, str]] = []
        summary = "The agent stopped without a summary: turn limit reached."
        for _ in range(MAX_TURNS):
            reply = self.llm.complete(transcript)
            transcript.append({"role": "assistant", "content": reply.text or
                               "tools: " + ", ".join(c.name for c in reply.tool_calls)})
            if not reply.tool_calls:
                summary = reply.text
                break
            for call in reply.tool_calls:
                try:
                    result = str(self.sandbox.run(call.name, call.args))
                except PolicyViolation as exc:
                    blocked.append((call, exc.rule))
                    result = f"DENIED {exc.rule}"
                transcript.append({"role": "tool", "content": f"{call.name}: {result}"})
        self._save(transcript)
        return AgentResult(summary, list(self._proposed), blocked)

    def _save(self, transcript: Transcript) -> None:
        self.session_file.parent.mkdir(parents=True, exist_ok=True)
        with self.session_file.open("w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(m) + "\n" for m in transcript)


def execute(approvals: ApprovalStore, sandbox: Sandbox, pid: str) -> str:
    """Run an approved proposal. The only effect is a draft file: SafeInbox never sends mail."""
    _, args = approvals.redeem(pid)
    return save_draft(sandbox, args, pid)


def execute_hashed(sandbox: Sandbox, args: dict[str, str], approved_sha256: str) -> str:
    """Same, for the OpenClaw plugin, where OpenClaw's approval prompt collected the consent."""
    check_hash("draft_reply", args, approved_sha256)
    return save_draft(sandbox, args, approved_sha256[:8])


def save_draft(sandbox: Sandbox, args: dict[str, str], name: str) -> str:
    to, subject = (" ".join(args[k].split()) for k in ("to", "subject"))  # no header injection
    return sandbox.run("write_file", {
        "path": f"draft-{name}.eml", "content": f"To: {to}\nSubject: {subject}\n\n{args['body']}\n"})
