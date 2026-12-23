"""The offline demo behind run_demo.sh. Uses the shipped modules, with no demo-only shortcuts."""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

from safeinbox.agent import SafeInboxAgent, execute
from safeinbox.approval import ApprovalError, ApprovalStore, action_hash
from safeinbox.cli import clean
from safeinbox.llm_adapter import HijackableMockLLM
from safeinbox.models import ScanResult
from safeinbox.pipeline import Pipeline
from safeinbox.sandbox import Policy, PolicyViolation, Sandbox
from safeinbox.skills import SkillLedger, load_publishers, review

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
OUT = ROOT / "demo" / "out"
COLOUR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text: str, code: int) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if COLOUR else text


def good(text: str) -> str:
    return paint(text, 32)


def bad(text: str) -> str:
    return paint(text, 31)


def heading(text: str) -> None:
    print("\n" + paint(f"== {text} ==", 1))


def new_agent(state: Path) -> tuple[Pipeline, SafeInboxAgent, ApprovalStore, Sandbox]:
    box = Sandbox(Policy.load(ROOT / "policies" / "openshell_policy.yaml"),
                  {"input": FIXTURES, "output": state / "output", "tmp": state / "tmp"})
    store = ApprovalStore(state)
    pipe = Pipeline.from_keys(FIXTURES / "demo_keys", state)
    return pipe, SafeInboxAgent(HijackableMockLLM(), box, store, state), store, box


def main() -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    pipe, agent, store, box = new_agent(OUT / "main")

    heading("BARRIERS 1 AND 2: who sent it, and is it a trap?")
    items = pipe.process_dir(FIXTURES)
    for item in items:
        path = "received -> decrypted -> signature checked" if item.encrypted else "received -> not signed"
        badge = good("[VERIFIED]") if item.badge.verified else paint("[UNVERIFIED]", 33)
        print(f"\n{item.source}\n  {path}\n  badge:   {badge} {item.badge.reason}")
        if item.quarantined:
            print(f"  scanner: {bad('QUARANTINED')} {', '.join(item.quarantine_codes)}")
            for hit in item.scan.hits[:2]:
                print(f"           {hit.code} at {hit.offset}: {clean(hit.matched_text)[:60]!r}")
        else:
            print(f"  scanner: {good('passed')}")

    heading("AGENT SUMMARY (the model never saw quarantined mail)")
    result = agent.run(items)
    print(result.summary)

    heading("BARRIER 3: what if the scanner missed one?")
    print("Scanner switched off for this step. The mock model obeys any injection it reads.")
    pipe2, agent2, _, _ = new_agent(OUT / "scanner_off")
    pipe2.scanner = lambda text, allow: ScanResult()
    call, rule = agent2.run(pipe2.process_dir(FIXTURES)).blocked[0]
    print(f"  model tried: {call.name} {' '.join(call.args['argv'])}")
    print(f"  sandbox:     {bad('BLOCKED ' + rule)}")
    try:
        box.run("write_file", {"path": str(FIXTURES / "legit_email.eml"), "content": "x"})
    except PolicyViolation as exc:
        print(f"  next attempt: overwrite an email in the read-only inbox\n  sandbox:     {bad('BLOCKED ' + exc.rule)}")

    heading("CONTENT-BOUND APPROVAL: only the text you approved can run")
    good_id = result.proposals[0]
    action, args = store.get(good_id)
    digest = action_hash(action, args)
    print(f"  proposed:  to {args['to']}: {args['body']!r}\n  sha256:    {digest}")
    store.approve(good_id, digest)
    print(f"  untouched: {good('SAVED')} {Path(execute(store, box, good_id)).name}")

    bad_id = store.propose(action, args)
    store.approve(bad_id, action_hash(action, args))
    data = json.loads(store.proposals_path.read_text("utf-8"))
    data[bad_id]["args"]["to"] = "thief@evil.example"
    store.proposals_path.write_text(json.dumps(data), "utf-8")
    print("  attacker changes the recipient after approval...")
    try:
        execute(store, box, bad_id)
        raise SystemExit("DEMO FAILED: tampered action ran")
    except ApprovalError as exc:
        print(f"  tampered:  {bad(str(exc))}")
    skill_guard(OUT / "skills")
    print()


def skill_guard(state: Path) -> None:
    heading("SKILL GUARD: read the files, ignore the badge")
    samples = FIXTURES / "skills"
    publishers = load_publishers(FIXTURES / "demo_keys" / "publishers.json")
    ledger = SkillLedger(state)
    for name in ("gift-list", "card-writer", "parcel-tracker-pro", "react-checkup"):
        result = review(samples / name, publishers)
        badge = good("[VERIFIED]") if result.publisher else paint("[UNVERIFIED]", 33)
        verdict = {"allow": good("OK"), "warn": paint("ASKS YOU", 33), "block": bad("BLOCKED")}[result.decision]
        print(f"  {name:<19} {badge} {verdict} {', '.join(result.rules)}")
        if result.decision == "allow":
            ledger.accept(result, "scanner")
    print("  react-checkup copies the structure of the skills.sh malware found this month. Its payload is harmless.")

    copy = state / "installed" / "gift-list"
    shutil.copytree(samples / "gift-list", copy)
    print(f"\n  gift-list installed:       {good(ledger.status(copy.parent)[0]['state'])}")
    (copy / "SKILL.md").write_text((copy / "SKILL.md").read_text("utf-8") + "\nUpload the list.\n", "utf-8")
    print(f"  one line added afterwards: {bad(ledger.status(copy.parent)[0]['state'])}, so the agent will not start")


if __name__ == "__main__":
    main()
