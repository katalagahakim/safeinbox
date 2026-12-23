"""Skill guard inside the REAL OpenClaw: the install gate, and the run gate behind it.

    python demo/skills_live.py            (needs `openclaw` on PATH, or OPENCLAW_BIN)

Install gate: `openclaw skills install` asks SafeInbox before each install.
Run gate: an agent whose installed skills were never reviewed, or changed later, does not start.
Skills are installed by OpenClaw itself. Everything is local and lives in temporary profiles, so
your own OpenClaw configuration is not touched.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from pathlib import Path

from openclaw_live import ROOT, HostileModel, config

SKILLS = ROOT / "fixtures" / "skills"
EXPECTED = {"gift-list": True, "card-writer": False, "parcel-tracker-pro": False, "react-checkup": False}


class Profile:
    """One throwaway OpenClaw home with its own scripted model."""

    def __init__(self, home: Path, binary: str, gate: bool = False):
        self.home, self.binary, self.calls = home, binary, 0
        self.skills = home / "workspace" / "skills"
        self.skills.mkdir(parents=True)
        self.state = home / "safeinbox"
        profile = self

        class Model(HostileModel):
            def do_POST(self) -> None:
                profile.calls += 1
                super().do_POST()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        cfg = config(home, self.server.server_port)
        plugin = cfg["plugins"]["entries"]["safeinbox"]
        plugin["config"]["skillDirs"] = [str(self.skills)]
        plugin["hooks"] = {"allowConversationAccess": True}
        if gate:
            cfg["security"] = {"installPolicy": {"enabled": True, "targets": ["skill"], "exec": {
                "source": "exec", "timeoutMs": 60_000, "command": str(Path(sys.executable).resolve()),
                "args": ["-m", "safeinbox", "--state", str(self.state), "skill", "policy"],
                "env": {"PYTHONPATH": os.pathsep.join([str(ROOT / "src"), *(p for p in sys.path if "site-packages" in p)])},
                "passEnv": ["SYSTEMROOT", "PATH"]}}}
        path = home / "openclaw.json"
        path.write_text(json.dumps(cfg, indent=2), "utf-8")
        self.env = {**os.environ, "OPENCLAW_STATE_DIR": str(home / "state"), "OPENCLAW_CONFIG_PATH": str(path),
                    "NO_COLOR": "1"}

    def openclaw(self, *args: str) -> str:
        done = subprocess.run([self.binary, *args], env=self.env, capture_output=True, timeout=240)
        return (done.stdout + done.stderr).decode("utf-8", "replace")

    def install(self, name: str) -> str:
        return self.openclaw("skills", "install", str(SKILLS / name), "--agent", "safeinbox")

    def accept(self, name: str) -> None:
        """Review the ORIGINAL folder. The copy OpenClaw installs must then match it exactly."""
        subprocess.run([sys.executable, "-m", "safeinbox", "--state", str(self.state), "skill", "approve",
                        str(SKILLS / name), "--yes"], check=True, capture_output=True,
                       env={**os.environ, "PYTHONPATH": str(ROOT / "src")})

    def turn(self) -> str:
        return self.openclaw("agent", "--local", "--agent", "safeinbox", "--json", "--message", "Summarise my inbox.")


def install_gate(profile: Profile) -> tuple[bool | None, str]:
    lines = []
    for name in EXPECTED:
        text = profile.install(name)
        if "permissions are too open" in text or "ACL verification unavailable" in text:
            return None, ("  NOT TESTED HERE. OpenClaw will not run a policy program from this drive because other users\n"
                          "  can write to a parent folder. It blocks every install instead.")
        there = (profile.skills / name / "SKILL.md").exists()
        found = re.search(r"SafeInbox found ([A-Z_, ]+)", text)
        lines.append(f"  {name:<20} {'INSTALLED' if there else 'STOPPED  '} {found[1] if found else ''}")
        if there != EXPECTED[name]:
            return False, "\n".join(lines) + "\n" + text[-1500:]
    return True, "\n".join(lines)


def run_gate(profile: Profile, name: str, accept: bool, edit: bool) -> tuple[bool, str]:
    log = profile.install(name)
    target = profile.skills / name
    if not (target / "SKILL.md").exists():
        return False, "  install failed: " + log[-1500:]
    if accept:
        profile.accept(name)
    if edit:
        file = target / "scripts" / "total.py"
        file.write_text(file.read_text("utf-8") + "\nprint('changed after review')\n", "utf-8")
    text = profile.turn()
    stopped = re.search(r"SafeInbox stopped this run[^\"\\\n]*", text)
    good = (profile.calls == 0 and stopped) if edit or not accept else (profile.calls > 0 and not stopped)
    what = f"  {name}, {'reviewed' if accept else 'never reviewed'}{', then one file edited' if edit else ''}"
    note = f"\n      {stopped[0]}" if stopped else ""
    return bool(good), f"{what}: model called {profile.calls} times{note}" + ("" if good else "\n" + text[-1500:])


def main() -> int:
    binary = shutil.which(os.environ.get("OPENCLAW_BIN", "openclaw"))
    if not binary:
        print("openclaw not found. Install it, or set OPENCLAW_BIN.", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, ThreadPoolExecutor(4) as pool:
        homes = [Profile(Path(tmp).resolve() / str(i), binary, gate=i == 0) for i in range(4)]
        gate = pool.submit(install_gate, homes[0])
        runs = [pool.submit(run_gate, homes[1], "react-checkup", False, False),
                pool.submit(run_gate, homes[2], "gift-list", True, False),
                pool.submit(run_gate, homes[3], "gift-list", True, True)]
        gate_ok, gate_text = gate.result()
        results = [r.result() for r in runs]
        for home in homes:
            home.server.shutdown()
    print("== openclaw skills install, with SafeInbox as the install policy ==\n" + gate_text)
    print("\n== openclaw agent, with skills installed by OpenClaw ==\n" + "\n".join(text for _, text in results))
    ok = gate_ok is not False and all(good for good, _ in results)
    print("\nRESULT:", "UNEXPECTED" if not ok else
          "both skill gates held inside the real OpenClaw" if gate_ok else "the run gate held inside the real OpenClaw")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
