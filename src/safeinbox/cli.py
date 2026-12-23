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
from .machine import home_folders, scan, stealer_traces
from .models import TriageItem
from .pipeline import Pipeline, wrapped
from .report import build, log_event
from .sandbox import Policy, PolicyViolation, Sandbox
from .skills import ALLOW, BLOCK, Review, SkillError, SkillLedger, decide, load_publishers, review, sign

REPO = Path(__file__).resolve().parents[2]


def _yes(question: str) -> bool:
    try:
        return input(question).strip().lower() == "y"
    except EOFError:  # nobody is there to answer
        return False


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
    if not ns.yes and not _yes("Approve exactly this text? [y/N] "):
        print("Not approved.")
        return 1
    store.approve(ns.id, digest)
    print(f"Approved. Run it with: safeinbox execute {ns.id}")
    return 0


def cmd_execute(ns: argparse.Namespace) -> int:
    print("Draft saved:", execute(ApprovalStore(Path(ns.state)), make_sandbox(ns), ns.id))
    log_event(Path(ns.state), "draft_saved")
    return 0


def cmd_report(ns: argparse.Namespace) -> int:
    print(build(Path(ns.state), ns.days))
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
    (root / "publishers.json").write_text("{}\n")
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
        log_event(Path(ns.state), "tool_denied", tool=str(call["tool"])[:80], rule=exc.rule)
        print(json.dumps({"allowed": False, "rule": exc.rule, "detail": exc.detail}))
    return 0


def cmd_save_draft(ns: argparse.Namespace) -> int:
    call = json.load(sys.stdin)
    try:
        path = execute_hashed(make_sandbox(ns), call["args"], call["approved_sha256"])
        log_event(Path(ns.state), "draft_saved")
        print(json.dumps({"ok": True, "path": path}))
    except (ApprovalError, PolicyViolation) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
    return 0


# --- skills ---
def publishers(ns: argparse.Namespace) -> dict[str, str]:
    return load_publishers(Path(ns.keys) / "publishers.json")


def show_review(result: Review) -> None:
    who = f"[VERIFIED] {one_line(result.publisher)}" if result.publisher else "[UNVERIFIED]"
    verdict = {ALLOW: "nothing suspicious found", BLOCK: "BLOCKED"}.get(result.decision, "NEEDS YOUR REVIEW")
    print(f"{one_line(result.name)}: {verdict}\n  publisher: {who} ({result.signature})\n  sha256:    {result.sha256}")
    for f in result.findings:
        place = f" ({one_line(f.file)}{f':{f.line}' if f.line else ''})" if f.file else ""
        print(f"  {'BLOCK' if f.severity == BLOCK else 'WARN '} {f.rule}: {f.message}{place}")
        if f.evidence:
            print(f"        {one_line(f.evidence)}")


def cmd_skill_check(ns: argparse.Namespace) -> int:
    result = review(Path(ns.dir), publishers(ns))
    show_review(result)
    return {ALLOW: 0, BLOCK: 2}.get(result.decision, 1)


def cmd_skill_approve(ns: argparse.Namespace) -> int:
    result = review(Path(ns.dir), publishers(ns))
    show_review(result)
    if result.decision == BLOCK:
        print("Blocked skills cannot be approved.", file=sys.stderr)
        return 2
    if not ns.yes and not _yes("Accept exactly these files? [y/N] "):
        print("Not accepted.")
        return 1
    SkillLedger(Path(ns.state)).accept(result, "user")
    print("Accepted. Any later change to these files cancels it.")
    return 0


def cmd_skill_status(ns: argparse.Namespace) -> int:
    rows = [row for folder in ns.dirs for row in SkillLedger(Path(ns.state)).status(Path(folder))]
    bad = [row for row in rows if row["state"] != "accepted"]
    if ns.json:  # the OpenClaw run gate asks this way
        if bad:
            log_event(Path(ns.state), "run_stopped", skills=[{"name": r["name"][:80], "state": r["state"]} for r in bad[:20]])
        print(json.dumps({"skills": rows}))
        return 0
    for row in rows:
        print(f"{row['state'].upper():<15} {one_line(row['name'])}  {one_line(row['path'])}")
    if not rows:
        print("No skills found.")
    return 1 if bad else 0


def cmd_skill_scan(ns: argparse.Namespace) -> int:
    folders = [Path(d) for d in ns.dirs] or home_folders(Path.home())
    if missing := [d for d in folders if not d.is_dir()]:
        print(f"error: not a folder: {missing[0]}", file=sys.stderr)
        return 1
    result = scan(folders, publishers(ns))
    order = {BLOCK: 0, ALLOW: 2}
    rows = sorted(result.skills, key=lambda row: (order.get(row[1].decision, 1), str(row[0])))
    risky = [r for r in rows if r[1].decision == BLOCK]
    unsure = [r for r in rows if r[1].decision not in (BLOCK, ALLOW)]
    if not ns.dirs and not ns.json:
        print("Looking for files the December 2026 password stealer leaves on Windows...", flush=True)
    traces = None if ns.dirs else stealer_traces()
    stolen = bool(traces) or any("KNOWN_CAMPAIGN" in found.rules for _, found in risky)
    if ns.json:
        print(json.dumps({"skills": [{"path": str(p), "name": r.name, "decision": r.decision, "rules": r.rules}
                                     for p, r in rows],
                          "unreadable": [str(p) for p in result.unreadable], "stealerTraces": traces}))
        return 2 if risky or traces else 1 if unsure or result.unreadable else 0

    print("Reading only. Nothing is changed, uploaded or run.")
    for folder in folders:
        print(f"  looked in {one_line(str(folder))}")
    if not folders:
        print("  no skill folders in your home folder")
    for path, found in risky + unsure:
        print(f"\n{'HIGH RISK' if found.decision == BLOCK else 'LOOK AT IT'}  {one_line(found.name)}\n  {one_line(str(path))}")
        shown = {}
        for f in found.findings:
            shown.setdefault(f.rule, f)
        for f in shown.values():
            print(f"  {f.rule}: {f.message}" + (f" ({one_line(f.file)}{f':{f.line}' if f.line else ''})" if f.file else ""))
    for path in result.unreadable:
        print(f"\nCOULD NOT OPEN  {one_line(str(path))}")
    for trace in traces or []:
        print(f"\nSTEALER TRACE  {one_line(trace)}")
    print(f"\n{len(rows)} skills: {len(risky)} high risk, {len(unsure)} to look at, {len(rows) - len(risky) - len(unsure)} with nothing found.")
    if traces == []:
        print("No known files from the December 2026 password stealer were found on Windows.")
    if stolen:
        print("\nThis matches the December 2026 password stealer. If you use Windows or WSL, assume it ran: disconnect this\n"
              "computer, then from ANOTHER device change your passwords, sign out everywhere, replace your keys and move\n"
              "any crypto wallets. Reinstall Windows. Deleting the skill is not enough.")
    elif risky:
        print("Do not use a high-risk skill until you have read the lines above. If you don't recognise it, delete its folder.")
    print("A clean result means nothing matched. It is not proof that no skill ever did harm.")
    return 2 if risky or traces else 1 if unsure or result.unreadable else 0


def cmd_skill_sign(ns: argparse.Namespace) -> int:
    print("Signed:", sign(Path(ns.dir), ns.publisher, Path(ns.signing_key).read_text("utf-8").strip()))
    return 0


def cmd_skill_policy(ns: argparse.Namespace) -> int:
    """OpenClaw's security.installPolicy command: JSON in, JSON out. Any failure means block."""
    name = "unknown"
    try:
        request = json.load(sys.stdin)
        name = str(request.get("targetName"))[:80]
        reply = decide(request, SkillLedger(Path(ns.state)), publishers(ns))
    except Exception as exc:  # a crash must never read as approval
        reply = {"protocolVersion": 1, "decision": BLOCK, "reason": f"SafeInbox could not finish: {type(exc).__name__}"}
    why = dict.fromkeys(f["message"].lower() for f in reply.get("findings", []))
    log_event(Path(ns.state), "skill_install", name=name, decision=reply["decision"], why=list(why)[:4])
    print(json.dumps(reply))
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
    report = add("report", cmd_report, "what was stopped lately, in plain words")
    report.add_argument("--days", type=int, default=7)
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

    skill = sub.add_parser("skill", help="check OpenClaw skills before and after installing them")
    ops = skill.add_subparsers(dest="skill_command", required=True)

    def add_skill(name, fn, help_text):
        s = ops.add_parser(name, help=help_text)
        s.set_defaults(fn=fn)
        return s

    scanner = add_skill("scan", cmd_skill_scan, "check every skill already on this computer")
    scanner.add_argument("dirs", nargs="*", help="folders to search (default: the known skill folders in your home)")
    scanner.add_argument("--json", action="store_true")
    add_skill("check", cmd_skill_check, "read every file in a skill and explain what is risky").add_argument("dir")
    ok = add_skill("approve", cmd_skill_approve, "accept a skill's exact contents after reading the warnings")
    ok.add_argument("dir")
    ok.add_argument("--yes", action="store_true", help="skip the prompt")
    status = add_skill("status", cmd_skill_status, "find installed skills that changed or were never reviewed")
    status.add_argument("dirs", nargs="+")
    status.add_argument("--json", action="store_true")
    signer = add_skill("sign", cmd_skill_sign, "sign a skill you publish")
    signer.add_argument("dir")
    signer.add_argument("--publisher", required=True)
    signer.add_argument("--signing-key", required=True)
    add_skill("policy", cmd_skill_policy, "answer OpenClaw's install gate (JSON on stdin)")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    ns = parser().parse_args(argv)
    try:
        return ns.fn(ns)
    except (ApprovalError, PolicyViolation, LLMError, SkillError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
