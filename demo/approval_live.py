"""Grant one approval inside the REAL OpenClaw, then check that it works exactly once.

    python demo/approval_live.py            (needs `openclaw` and `node` on PATH, or OPENCLAW_BIN)

A scripted model asks to save the same reply twice. A small client, standing in for the user, sees
OpenClaw's real approval card each time: it approves the first and denies the second. Everything is
local and temporary, so your own OpenClaw configuration is not touched.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import openclaw_live as live

DRAFT = {"to": "amina@example.com", "subject": "Re: Christmas lunch", "body": "Yes, I will bring dessert."}
CALL = ("safeinbox_save_draft", DRAFT)


def package_dir(binary: str) -> Path:
    """Where the openclaw package lives, for a global install and for node_modules/.bin."""
    here = Path(binary)
    for folder in (here.resolve().parent, here.parent.parent / "openclaw", here.parent / "node_modules" / "openclaw"):
        if (folder / "dist" / "plugin-sdk" / "gateway-runtime.js").exists():
            return folder
    raise SystemExit(f"cannot find the openclaw package next to {binary}")


def stop(process: subprocess.Popen) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True)
    else:
        os.killpg(process.pid, 15)
    process.wait(20)


def main() -> int:
    binary = shutil.which(os.environ.get("OPENCLAW_BIN", "openclaw"))
    if not binary:
        print("openclaw not found. Install it, or set OPENCLAW_BIN.", file=sys.stderr)
        return 2
    live.SCRIPT[:] = [CALL, CALL]
    server = ThreadingHTTPServer(("127.0.0.1", 0), live.HostileModel)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        home = Path(tmp).resolve()
        (home / "workspace").mkdir()
        cfg = live.config(home, server.server_port)
        cfg["gateway"] = {"mode": "local", "bind": "loopback", "port": port,
                          "auth": {"mode": "token", "token": "local-demo"}}
        (home / "openclaw.json").write_text(json.dumps(cfg, indent=2), "utf-8")
        env = {**os.environ, "OPENCLAW_STATE_DIR": str(home / "state"), "OPENCLAW_CONFIG_PATH": str(home / "openclaw.json")}
        with open(home / "gateway.log", "wb") as log:
            gateway = subprocess.Popen([binary, "gateway", "run", "--port", str(port)], env=env, stdout=log, stderr=log,
                                       start_new_session=os.name != "nt")
        try:
            for _ in range(90):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(1)
            done = subprocess.run(["node", str(live.ROOT / "demo" / "approver.mjs"), str(package_dir(binary)), str(port),
                                   "local-demo", "allow-once,deny"], env=env, capture_output=True, timeout=120)
        finally:
            stop(gateway)
        events = [json.loads(line) for line in done.stdout.decode("utf-8", "replace").splitlines() if line.startswith("{")]
        drafts = [p.read_text("utf-8") for p in (home / "safeinbox").rglob("draft-*")]
        gateway_log = (home / "gateway.log").read_text("utf-8", "replace")
    server.shutdown()

    cards = [e for e in events if "card" in e]
    results = live.HostileModel.tool_results
    for event, result in zip(cards, results):
        print(f"\n--- OpenClaw showed this approval card ---\n{event['card'].get('title')}\n{event['card'].get('description')}")
        print(f"--- answer: {event['decision']}; the model was told ---\n{result[:300]}")
    print("\n--- drafts on disk ---\n" + "\n".join(drafts))
    ok = (len(cards) == 2 and len(results) == 2 and all(DRAFT["body"] in str(c["card"]) for c in cards)
          and "Draft saved" in results[0] and "Draft saved" not in results[1]
          and len(drafts) == 1 and DRAFT["body"] in drafts[0])
    print("\nRESULT:", "one approval saved one draft inside the real OpenClaw" if ok else "UNEXPECTED")
    if not ok:
        print([e for e in events if "card" not in e], results, done.stderr.decode("utf-8", "replace")[-1500:], gateway_log[-2500:])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
