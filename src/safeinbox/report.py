"""A short, plain-words report of what SafeInbox stopped. Everything comes from local log files."""
from __future__ import annotations

import json
from collections import Counter
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path

# What each reason code means to someone who has never read the source.
MEANING = {
    "INSTRUCTION_OVERRIDE": "told your AI to ignore its instructions",
    "ROLE_HIJACK": "tried to give your AI a new role",
    "TOOL_ABUSE": "told your AI to run a command or tool",
    "HIDDEN_CONTENT": "contained text hidden from you",
    "ENCODED_PAYLOAD": "contained scrambled text",
    "SUSPICIOUS_URL": "contained a link used in attacks",
    "SIGNATURE_INVALID": "was changed after it was signed",
    "DECRYPT_FAILED": "could not be decrypted with your key",
    "MALFORMED": "was damaged or deliberately broken",
    "OVERSIZED": "was too large to check",
}
ACTION = {
    "NETWORK_METHOD_DENIED": "sending data out",
    "NETWORK_DOMAIN_DENIED": "contacting a site you have not listed",
    "NETWORK_URL_DENIED": "opening an unsafe link",
    "BINARY_DENIED": "running a program",
    "ARGS_DENIED": "running a program in a way it is not allowed to",
    "CURL_FLAG_DENIED": "running a program in a way it is not allowed to",
    "FS_READ_DENIED": "reading a file outside the inbox",
    "FS_WRITE_DENIED": "writing a file outside its folder",
    "TOOL_DENIED": "using a tool the inbox agent does not need",
}


def log_event(state: Path, kind: str, **details) -> None:
    """Append one line. A full disk must not change a security decision, so failures are ignored."""
    with suppress(OSError):
        state.mkdir(parents=True, exist_ok=True)
        with (state / "events.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(), "kind": kind, **details}) + "\n")


def _recent(path: Path, since: datetime) -> list[dict]:
    rows = []
    for line in path.read_text("utf-8", "replace").splitlines() if path.exists() else []:
        with suppress(ValueError, KeyError, TypeError):  # a half-written line must not hide the rest
            row = json.loads(line)
            if datetime.fromisoformat(row["time"]) >= since:
                rows.append(row)
    return rows


def _plain(value: object, limit: int = 60) -> str:
    """Names come from strangers. Show them on one line, without control characters."""
    text = " ".join(str(value).split())
    return "".join(c if c.isprintable() else "?" for c in text)[:limit]


def _count(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def build(state: Path, days: int = 7, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    # The inbox is read again on every run, so the same email can be logged many times.
    mail = {(r.get("source"), r.get("sender"), tuple(r.get("reasons", []))): r
            for r in _recent(state / "quarantine.jsonl", since)}
    events = _recent(state / "events.jsonl", since)

    def of(kind: str) -> list[dict]:
        return [e for e in events if e["kind"] == kind]

    installs = {(e.get("name"), e.get("decision")): e for e in of("skill_install")}
    stopped = [e for e in installs.values() if e.get("decision") != "allow"]
    lines = [f"SafeInbox report: {since:%d %b} to {now:%d %b %Y}", ""]

    lines.append(f"Emails held back: {len(mail)}")
    for row in mail.values():
        why = "; ".join(MEANING.get(code, _plain(code)) for code in row.get("reasons", []))
        proof = " (the sender was verified, the message was still unsafe)" if row.get("badge") == "VERIFIED" else ""
        lines.append(f"  {_plain(row.get('source'))} from {_plain(row.get('sender'))}: {why}{proof}")

    lines += ["", f"Skills stopped before install: {len(stopped)}"]
    for row in stopped:
        verdict = "blocked" if row.get("decision") == "block" else "waiting for your review"
        lines.append(f"  {_plain(row.get('name'))}: {verdict} ({_plain('; '.join(row.get('why', [])), 260) or 'it could not be read'})")

    changed = Counter((s.get("name"), s.get("state")) for e in of("run_stopped") for s in e.get("skills", []))
    lines += ["", f"Agent runs stopped because of a skill: {len(of('run_stopped'))}"]
    lines += [f"  {_plain(name)}: {_plain(what)} ({_count(n, 'time')})" for (name, what), n in changed.most_common(10)]

    denied = Counter((e.get("tool"), e.get("rule")) for e in of("tool_denied"))
    lines += ["", f"Actions your agent tried and was refused: {sum(denied.values())}"]
    lines += [f"  {_plain(tool)}: {ACTION.get(rule, _plain(rule))} ({_count(n, 'time')})" for (tool, rule), n in denied.most_common(10)]

    lines += ["", f"Drafts you approved and saved: {len(of('draft_saved'))}"]
    if not (mail or stopped or changed or denied):
        lines += ["", "Nothing was stopped. That means nothing matched, not that nothing was tried."]
    return "\n".join(lines)
