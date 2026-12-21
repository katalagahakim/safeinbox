"""Command line entry point: `safeinbox run <inbox_dir>`."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .agent import SafeInboxAgent, execute, execute_hashed
from .approval import ApprovalError, ApprovalStore, action_hash
from .crypto import generate_age_identity, generate_signing_key, seal
from .llm_adapter import HijackableMockLLM, LLMError, OpenClawClient
from .models import TriageItem
from .pipeline import Pipeline, wrapped
from .sandbox import Policy, PolicyViolation, Sandbox

REPO = Path(__file__).resolve().parents[2]


def clean(text: str) -> str:
    """Strip control characters so an email cannot drive the user's terminal."""
    return "".join(c if c.isprintable() or c == "\n" else "?" for c in text)


def one_line(text: str) -> str:
    return clean(" ".join(text.split()))


def make_sandbox(ns: argparse.Namespace) -> Sandbox:
    state = Path(ns.state)
    dirs = {"input": Path(ns.inbox), "output": state / "output", "tmp": state / "tmp"}
    for name in ("output", "tmp"):
        dirs[name].mkdir(parents=True, exist_ok=True)
    return Sandbox(Policy.load(Path(ns.policy)), dirs)


def make_pipeline(ns: argparse.Namespace) -> Pipeline:
    return Pipeline.from_keys(Path(ns.keys), Path(ns.state), tuple(ns.allow_url_domain))


def describe(item: TriageItem) -> str:
    where = f"QUARANTINED {', '.join(item.quarantine_codes)}" if item.quarantined else "passed"
    return f"[{item.badge.label}] {one_line(item.source)}: {where} ({item.badge.reason})"


def cmd_run(ns: argparse.Namespace) -> int:
    items = make_pipeline(ns).process_dir(Path(ns.inbox))
    if not items:
        print("No .eml or .eml.age files found.")
        return 0
    print("Barriers")
    for item in items:
        print("  " + describe(item))
    store = ApprovalStore(Path(ns.state))
    llm = OpenClawClient() if ns.llm == "openclaw" else HijackableMockLLM()
    result = SafeInboxAgent(llm, make_sandbox(ns), store, Path(ns.state)).run(items)
    print("\nSummary\n" + clean(result.summary))
    for call, rule in result.blocked:
        print(f"\nBlocked tool call: {call.name} ({rule})")
    for pid in result.proposals:
        print(f"\nReply proposed. Review it with: safeinbox approve {pid}")
    return 0


def cmd_approve(ns: argparse.Namespace) -> int:
    store = ApprovalStore(Path(ns.state))
    action, args = store.get(ns.id)
    digest = action_hash(action, args)
    print(f"Action: {action}")
    for key, value in args.items():
        print(f"{key}: {clean(value)}")
    print(f"SHA-256: {digest}")
    if not ns.yes and input("Approve exactly this text? [y/N] ").strip().lower() != "y":
        print("Not approved.")
        return 1
    store.approve(ns.id, digest)
    print(f"Approved. Run it with: safeinbox execute {ns.id}")
    return 0


def cmd_execute(ns: argparse.Namespace) -> int:
    print("Draft saved:", execute(ApprovalStore(Path(ns.state)), make_sandbox(ns), ns.id))
    return 0


def cmd_keygen(ns: argparse.Namespace) -> int:
    root = Path(ns.dir)
    if (root / "age.key").exists():
        print(f"{root / 'age.key'} already exists; not overwriting it.", file=sys.stderr)
        return 1
    root.mkdir(parents=True, exist_ok=True)
    age_secret, age_public = generate_age_identity()
    sign_secret, sign_public = generate_signing_key()
    for name, value in (("age.key", age_secret), ("signing.key", sign_secret)):
        fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(value + "\n")
    (root / "keyring.json").write_text("{}\n")
    print(f"Give these to people who write to you:\n  age recipient: {age_public}\n"
          f"  signing key:   {sign_public}\nAdd their signing keys to {root / 'keyring.json'}")
    return 0


def cmd_seal(ns: argparse.Namespace) -> int:
    key = Path(ns.signing_key).read_text("utf-8").strip()
    env = seal(Path(ns.eml).read_bytes(), ns.sender, key, ns.recipient)
    Path(ns.out or ns.eml + ".age").write_text(env.to_json() + "\n", "utf-8")
    return 0


# --- JSON commands used by the OpenClaw plugin ---
def cmd_triage(ns: argparse.Namespace) -> int:
    items = make_pipeline(ns).process_dir(Path(ns.inbox))
    held = [i for i in items if i.quarantined]
    # Quarantined senders, subjects and file names are attacker-controlled, so the model gets
    # only counts and reason codes. The user reads the details in quarantine.jsonl.
    print(json.dumps({
        "messages": wrapped(items),
        "quarantined": {"count": len(held), "reasons": sorted({c for i in held for c in i.quarantine_codes})}}))
    return 0


def cmd_check_tool(ns: argparse.Namespace) -> int:
    call = json.load(sys.stdin)
    try:
        make_sandbox(ns).check(call["tool"], call["args"])
        print(json.dumps({"allowed": True}))
    except PolicyViolation as exc:
        print(json.dumps({"allowed": False, "rule": exc.rule, "detail": exc.detail}))
    return 0


def cmd_save_draft(ns: argparse.Namespace) -> int:
    call = json.load(sys.stdin)
    try:
        path = execute_hashed(make_sandbox(ns), call["args"], call["approved_sha256"])
        print(json.dumps({"ok": True, "path": path}))
    except (ApprovalError, PolicyViolation) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="safeinbox", description="An email guardian with three security barriers.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--state", default=".safeinbox", help="folder for logs, proposals and drafts")
    p.add_argument("--keys", default=os.environ.get("SAFEINBOX_KEYS", str(REPO / "fixtures" / "demo_keys")))
    p.add_argument("--policy", default=os.environ.get(
        "SAFEINBOX_POLICY", str(REPO / "policies" / "openshell_policy.yaml")))
    p.add_argument("--allow-url-domain", action="append", default=[], metavar="DOMAIN",
                   help="treat links to this domain as safe (repeatable)")
    p.set_defaults(inbox=".")
    sub = p.add_subparsers(dest="command", required=True)

    def add(name, fn, help_text=None):
        s = sub.add_parser(name, help=help_text) if help_text else sub.add_parser(name)
        s.set_defaults(fn=fn)
        return s

    run = add("run", cmd_run, "triage an inbox folder and summarise what is safe")
    run.add_argument("inbox")
    run.add_argument("--llm", choices=("mock", "openclaw"), default="mock")
    approve = add("approve", cmd_approve, "review a proposed reply and lock its exact text")
    approve.add_argument("id")
    approve.add_argument("--yes", action="store_true", help="skip the prompt")
    add("execute", cmd_execute, "save an approved reply as a draft").add_argument("id")
    add("keygen", cmd_keygen, "create your own keys").add_argument("dir")
    sealer = add("seal", cmd_seal, "encrypt and sign an .eml for someone")
    sealer.add_argument("eml")
    sealer.add_argument("--from", dest="sender", required=True)
    sealer.add_argument("--signing-key", required=True)
    sealer.add_argument("--recipient", required=True, help="their age1... key")
    sealer.add_argument("--out")
    add("triage", cmd_triage, "JSON for the OpenClaw plugin").add_argument("inbox")
    add("check-tool", cmd_check_tool, "JSON policy check for the OpenClaw plugin")
    add("save-draft", cmd_save_draft, "JSON hash-locked draft for the OpenClaw plugin")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    ns = parser().parse_args(argv)
    try:
        return ns.fn(ns)
    except (ApprovalError, PolicyViolation, LLMError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
