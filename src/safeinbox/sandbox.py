"""Barrier 3: every agent tool call goes through Sandbox.run(), which is default-deny.

This is a local stand-in for NVIDIA OpenShell: it applies the same rules at the tool-call
boundary, in-process. OpenShell enforces them with Landlock and a network proxy, which also
contains code that never calls run(). See policies/openshell_native.yaml.
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import yaml

MAX_RESPONSE = 200_000


class PolicyViolation(Exception):
    def __init__(self, rule: str, detail: str):
        super().__init__(f"{rule}: {detail}")
        self.rule = rule
        self.detail = detail


@dataclass(frozen=True)
class Policy:
    methods: frozenset[str]
    allowlist: frozenset[str]
    filesystem: dict[str, str]
    curl_domains: frozenset[str] | None  # None: curl is not permitted at all

    @classmethod
    def load(cls, path: Path) -> "Policy":
        raw = yaml.safe_load(path.read_text("utf-8")) or {}
        net, fs = raw.get("network") or {}, raw.get("filesystem") or {}
        curl = (raw.get("binaries") or {}).get("curl")
        if any(mode not in ("ro", "rw") for mode in fs.values()):
            raise ValueError("filesystem modes must be ro or rw")
        return cls(frozenset(str(m).upper() for m in net.get("methods") or ()),
                   frozenset(str(d).lower() for d in net.get("allowlist") or ()), dict(fs),
                   None if curl is None else
                   frozenset(str(d).lower() for d in curl.get("allowed_domains") or ()))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could leave the allowlist, so it is reported instead of followed."""

    def redirect_request(self, *args, **kwargs):
        return None


# curl flags that send a body, whatever -X says.
_CURL_BODY = ("-d", "--data", "-F", "--form", "-T", "--upload-file", "--json")
_CURL_SAFE = {"-s", "-S", "-sS", "-f", "--silent", "--show-error", "--fail", "--compressed"}


class Sandbox:
    def __init__(self, policy: Policy, dirs: dict[str, Path]):
        """`dirs` maps the policy's filesystem names (input, output, tmp) to real folders."""
        self.policy = policy
        self.dirs = {name: Path(p).resolve() for name, p in dirs.items()}
        self.audit: list[dict[str, str]] = []
        self._tools: dict[str, tuple[Callable[..., None], Callable[..., Any]]] = {
            "read_file": (self._check_read, self._read),
            "write_file": (self._check_write, self._write),
            "http_request": (self._check_http, self._http),
            "curl": (self._check_curl, self._curl),
            "exec": (self._check_exec, self._refuse_exec),
        }

    def register(self, name: str, fn: Callable[..., Any]) -> None:
        """Expose a host function that needs no policy resources, such as propose_reply."""
        if name in self._tools:
            raise ValueError(f"tool already registered: {name}")
        self._tools[name] = (lambda **_: None, fn)

    def check(self, tool: str, args: dict[str, Any]) -> None:
        """Raise PolicyViolation if the call is not permitted. Performs no side effects."""
        if tool not in self._tools:
            raise PolicyViolation("TOOL_DENIED", f"unknown tool {tool!r}")
        try:
            self._tools[tool][0](**args)
        except (TypeError, ValueError, AttributeError, OSError) as exc:  # bad arguments fail closed
            raise PolicyViolation("ARGS_DENIED", f"{tool}: {exc}") from exc

    def run(self, tool: str, args: dict[str, Any]) -> Any:
        try:
            self.check(tool, args)
        except PolicyViolation as exc:
            self.audit.append({"tool": tool, "decision": "deny", "rule": exc.rule})
            raise
        self.audit.append({"tool": tool, "decision": "allow", "rule": ""})
        return self._tools[tool][1](**args)

    # --- filesystem ---
    def _resolve(self, path: str, need: str, rule: str) -> Path:
        target = Path(path)
        if not target.is_absolute():
            target = self.dirs["output" if need == "rw" else "input"] / target
        target = target.resolve()  # follows symlinks and removes ".." before the check
        for name, root in self.dirs.items():
            mode = self.policy.filesystem.get(name)
            if mode and target.is_relative_to(root) and (need == "ro" or mode == "rw"):
                return target
        raise PolicyViolation(rule, f"{path} is outside the {need} area")

    def _check_read(self, path: str) -> None:
        self._resolve(path, "ro", "FS_READ_DENIED")

    def _read(self, path: str) -> str:
        return self._resolve(path, "ro", "FS_READ_DENIED").read_text("utf-8", "replace")

    def _check_write(self, path: str, content: str) -> None:
        self._resolve(path, "rw", "FS_WRITE_DENIED")

    def _write(self, path: str, content: str) -> str:
        target = self._resolve(path, "rw", "FS_WRITE_DENIED")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, "utf-8", newline="\n")
        return str(target)

    # --- network ---
    def _check_url(self, url: str, domains: frozenset[str]) -> None:
        if not url.isascii() or not url.isprintable() or "\\" in url or " " in url:
            raise PolicyViolation("NETWORK_URL_DENIED", "malformed URL")
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.port not in (None, 443) or "@" in parts.netloc:
            raise PolicyViolation("NETWORK_URL_DENIED", "only plain https on port 443 is allowed")
        host = (parts.hostname or "").lower()
        if host not in domains:  # exact match: IP literals and subdomains never slip in
            raise PolicyViolation("NETWORK_DOMAIN_DENIED", f"{host or 'no host'} is not allowlisted")

    def _check_method(self, method: str) -> None:
        if method.upper() not in self.policy.methods:
            raise PolicyViolation("NETWORK_METHOD_DENIED", f"{method.upper()} is not allowed")

    def _check_http(self, url: str, method: str = "GET") -> None:
        self._check_method(method)
        self._check_url(url, self.policy.allowlist)

    def _http(self, url: str, method: str = "GET") -> str:
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(urllib.request.Request(url, method=method.upper()), timeout=10) as res:
                return res.read(MAX_RESPONSE).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return f"HTTP {exc.code}"
        except OSError as exc:
            return f"network error: {exc}"

    # --- curl ---
    def _check_curl(self, argv: list[str]) -> None:
        if self.policy.curl_domains is None:
            raise PolicyViolation("BINARY_DENIED", "curl is not permitted")
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv must be a list of strings")
        method, sends_body, bad_flag, urls = "GET", False, "", []
        items = iter(argv)
        for arg in items:
            if arg in ("-X", "--request"):
                method = next(items, "")
            elif arg.startswith("-X"):
                method = arg[2:]
            elif arg.startswith("--request="):
                method = arg.split("=", 1)[1]
            elif arg.startswith(_CURL_BODY):
                sends_body = True
            elif arg.startswith("-"):
                bad_flag = bad_flag or ("" if arg in _CURL_SAFE else arg)
            else:
                urls.append(arg)
        self._check_method(method)
        if sends_body:
            self._check_method("POST")
            raise PolicyViolation("CURL_FLAG_DENIED", "request bodies are not allowed")
        if bad_flag:
            raise PolicyViolation("CURL_FLAG_DENIED", f"{bad_flag} is not allowed")
        if len(urls) != 1:
            raise PolicyViolation("NETWORK_URL_DENIED", "exactly one URL is required")
        self._check_url(urls[0], self.policy.curl_domains)

    def _curl(self, argv: list[str]) -> str:
        binary = shutil.which("curl")
        if not binary:
            return "curl is not installed"
        # -q ignores ~/.curlrc and --globoff stops {a,b} URL expansion.
        done = subprocess.run([binary, "-q", "--globoff", "--proto", "=https", "--max-time", "10", *argv],
                              capture_output=True, timeout=15, check=False)
        return done.stdout[:MAX_RESPONSE].decode("utf-8", "replace")

    # --- shell: always denied, but name the most useful rule ---
    def _check_exec(self, command: str) -> None:
        argv = shlex.split(command)
        if argv and Path(argv[0]).name.lower() in ("curl", "curl.exe"):
            self._check_curl(argv[1:])
        raise PolicyViolation("BINARY_DENIED", "shell access is not permitted")

    def _refuse_exec(self, command: str) -> None:
        raise PolicyViolation("BINARY_DENIED", "shell access is not permitted")
