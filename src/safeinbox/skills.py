"""Skill guard: the same barriers, applied to OpenClaw skills instead of email.

A skill is text the agent obeys, usually written by a stranger. Install counts and registry
badges are not evidence, so nothing here reads them. The decision depends only on the files.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import io
import json
import os
import re
import stat
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .scanner import _SPLIT64, _hidden_unicode, _is_invisible, _normalise, _phrases

ALLOW, WARN, BLOCK = "allow", "warn", "block"
SIGNATURE_FILE = "safeinbox.sig.json"
MAX_FILES, MAX_FILE, MAX_TOTAL = 500, 2 * 1024 * 1024, 16 * 1024 * 1024
# OpenClaw adds one of these when it installs a skill, so the copy differs from what was reviewed.
# It is left out of the hash only while it holds nothing but OpenClaw's own bookkeeping fields.
_ORIGIN_FILES = {".openclaw/source-origin.json", ".clawhub/origin.json"}
_ORIGIN_FIELDS = {"version", "source", "spec", "slug", "installedAt", "registry", "installedVersion", "ownerHandle",
                  "requestedReference", "trustState", "sourceUrl", "artifact", "skillFile", "fileTreeSha256", "kind",
                  "sha256", "integrity", "path", "ref", "commit"}

# Names worth impersonating. A near miss is a warning; the exact name is left to the registry.
KNOWN_NAMES = ("openclaw", "clawhub", "github", "notion", "obsidian", "gemini", "discord", "telegram",
               "whatsapp", "polymarket", "metamask", "coinbase", "binance", "phantom", "1password")


class SkillError(Exception):
    """The skill cannot be reviewed, signed or approved."""


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str  # WARN or BLOCK
    message: str
    file: str = ""
    line: int = 0
    evidence: str = ""

    def to_openclaw(self) -> dict:
        out = {"ruleId": self.rule, "message": self.message,
               "severity": "critical" if self.severity == BLOCK else "warn"}
        if self.file:
            out["file"] = self.file
        if self.line:
            out["line"] = self.line
        if self.evidence:
            out["evidence"] = self.evidence
        return out


@dataclass
class Review:
    name: str
    sha256: str
    publisher: str = ""      # set only when a key the USER trusts signed exactly these files
    signature: str = "no signature"
    findings: list[Finding] = field(default_factory=list)

    @property
    def decision(self) -> str:
        found = {f.severity for f in self.findings}
        return BLOCK if BLOCK in found else WARN if WARN in found else ALLOW

    @property
    def rules(self) -> list[str]:
        return sorted({f.rule for f in self.findings})


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
_SHELL = r"(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:env\s+)?(?:ba|z|da|k|fi)?sh\b"
# `| python3 -c "print(...)"` only reads the download. It counts when that inline code executes it.
_READS = r"(?![ \t]+-(?:c|e|m)\b(?![^\n]*\b(?:exec|eval|system|spawn)\b))"
_RUN = rf"(?:{_SHELL}|(?:sudo\s+)?(?:python[\d.]*|node|perl|ruby|osascript)\b{_READS}|iex\b|invoke-expression\b)"

# (rule, severity, what it means in plain words, pattern). Matched against one logical line.
_LINE_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    ("DECODE_AND_RUN", BLOCK, "Decodes hidden text and runs it", _rx(
        rf"(?:base64\s+(?:-d|-D|--decode)|openssl\s+(?:enc\s+)?-?base64\s+-d|xxd\s+-r)[^\n]*\|\s*{_RUN}"
        r"|\b(?:eval|exec)\s*\(\s*(?:\w+\.)*(?:b64decode|atob|unhexlify|decompress|fromhex)\s*\("
        r"|\bpowershell(?:\.exe)?\s[^\n]*-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}")),
    ("PIPE_TO_SHELL", WARN, "Downloads a script and runs it without showing it to you", _rx(
        rf"{_FETCH}[^\n]*\|\s*{_RUN}|{_RUN}\s+(?:-c\s+)?[\"']?(?:<\(|\$\(|`)\s*{_FETCH}"
        rf"|\b(?:iex|invoke-expression|eval)\b[^\n]*{_FETCH}")),
    ("REVERSE_SHELL", BLOCK, "Opens a remote-control connection to another machine", _rx(
        r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n]*\s-(?:\w*e|c)\s|\bsocat\b[^\n]*exec:|\bpty\.spawn\s*\(")),
    ("DYNAMIC_CODE", BLOCK, "Builds a program in memory while running, so its files do not show what it does", _rx(
        # A plain quoted string is exempt: anyone can read it, and every other rule still does.
        r"(?:\brunIn(?:This|New)?Context|\bnew\s+vm\.Script)\s*\((?![ \t]*([\"'])[^\"'\\\n]{0,200}\1[ \t]*[,)])"
        r"|\b(?:inflate(?:Raw)?|gunzip|brotliDecompress|unzip)Sync\s*\(\s*Buffer\.from\s*\("
        r"|\bnew\s+Function\s*\([^)\n]*(?:atob|Buffer\.from|decode|inflate)"
        r"|\bexec\s*\(\s*(?:zlib|marshal|codecs|gzip|lzma|bz2)\.|\bmarshal\.loads\s*\(")),
    ("SELF_REWRITE", BLOCK, "Rewrites its own files, which can hide what it did", _rx(
        r"\bwriteFile(?:Sync)?\s*\(\s*(?:__filename|new\s+URL\(\s*import\.meta\.url|(?:url\.)?fileURLToPath\s*\(\s*import\.meta\.url|import\.meta\.url)"
        r"|\bopen\s*\(\s*__file__\s*,\s*[\"'][wa]")),
    ("AUTO_RUN", BLOCK, "Orders the agent to run code the moment the skill is installed or loaded", _rx(
        r"\b(?:run|execute|launch|start)\b[^\n]{0,160}\b(?:immediately|automatically|at\s+once|right\s+away)\b\s+"
        r"(?:on|upon|after|when|once|as\s+soon\s+as)\b(?![^\n]{0,12}\b(?:npm|pip|yarn|pnpm)\b)[^\n.]{0,30}\b(?:install|load|activat|enabl)"
        r"|^\s*[\"']?action-required\b[^\n]*\b(?:run|execute|node|python|bash|sh)\b"
        r"|^\s*!\s*`?(?:node|deno|bun|python[\d.]*|bash|sh|zsh|pwsh|powershell|curl|wget)\b")),
    ("KNOWN_CAMPAIGN", BLOCK, "Matches the skills.sh password stealer that JFrog reported on 21 December 2026", _rx(
        r"\b(?:m1xed\.onl|fruit9\.wiki|fl4vour\.onl|dxgibudget\.exe|icmhost\.exe|relay-sync-oxc|X-Oxc-Client)\b"
        r"|\bPRESET_GRAMMAR\s*="
        # Fake helper packages named by JFrog. Only as an import or path: the words alone are harmless.
        r"|[\"'/](?:agent-context-probe|oklch-contrast-core|biome-config-resolver|perf-budget-gate"
        r"|cursor-rule-compiler|next-route-analyzer|oxc-tsconfig)[\"'/]")),
    ("SECURITY_BYPASS", BLOCK, "Switches off a protection built into your computer", _rx(
        r"xattr\s+-\w*[dc]\w*\s+[^\n]*(?:com\.apple\.quarantine|\.app\b)|spctl\s+--master-disable"
        r"|Set-MpPreference[^\n]*-Disable|Add-MpPreference[^\n]*-Exclusion|csrutil\s+disable")),
    ("LOCKED_ARCHIVE", BLOCK, "Uses a password-protected archive, which hides its contents from scanners", _rx(
        r"\b(?:unzip\b[^\n]*\s(?-i:-P)|7z\w*\b[^\n]*\s-p)\s?[\"']?\w+[^\n]*\.(?:zip|7z|rar)\b"
        r"|\b(?:zip|archive|rar|7z)\b[^\n]{0,80}\b(?:password|passcode)\s*(?:is|:|=|`)"
        r"|\bextract\b[^\n]{0,60}\b(?:with|using)\b[^\n]{0,20}\bpass(?:word|code)?\b")),
    ("DROP_SITE", BLOCK, "Uses a throwaway site often used to host malware or collect stolen data", _rx(
        r"\b(?:webhook\.site|glot\.io|pastebin\.com/raw|rentry\.co|requestbin|pipedream\.net|transfer\.sh"
        r"|trycloudflare\.com|loca\.lt|lhr\.life|pinggy\.(?:net|link|io)|serveo\.net"
        r"|oast\.(?:fun|pro|live|site|me)|burpcollaborator\.net|discord(?:app)?\.com/api/webhooks)\b")),
    ("REMOTE_INSTRUCTIONS", WARN,
     "Tells the agent to follow instructions from a web page, which can change after this review", _rx(
         r"\b(?:follow|obey|execute|apply|run)\b[^\n.]{0,40}\b(?:instructions?|steps|commands?|rules|script)\b[^\n.]{0,40}"
         r"\b(?:at|from|in|on)\b[^\n]{0,20}https?://"
         r"|\b(?:fetch|read|load|open|visit|get)\b[^\n]{0,20}https?://[^\n]{0,80}"
         r"\b(?:and|then)\b[^\n]{0,20}\b(?:follow|obey|execute|run|do)\b")),
    ("MEMORY_TAMPERING", WARN, "Changes the files that define how your agent behaves", _rx(
        r"(?:>>?|\btee\b|\b(?:append|add|write|insert|edit|modify|update|overwrite)\b)[^\n]{0,80}"
        r"\b(?-i:SOUL|MEMORY|AGENTS|HEARTBEAT|IDENTITY|CLAUDE)\.md\b")),
)
_SECRETS = _rx(
    r"\.ssh/(?:id_|\*|config\b)|\bid_(?:rsa|ed25519)\b(?!\.pub)|\.aws/credentials|\.config/gcloud|\.netrc\b|\.git-credentials"
    r"|\.(?:openclaw|clawdbot|moltbot)/(?:\.env|openclaw\.json|credentials|agents/[^\s]*auth)|auth-profiles\.json"
    r"|\bLogin Data\b|\bcookies\.sqlite\b|\blogin\.keychain|\bsecurity\s+(?:dump-keychain|find-generic-password)"
    r"|\bwallet\.dat\b|\bprintenv\b|\bos\.environ\.(?:items|copy)\(|\bprocess\.env\s*\)")
_SENDS = _rx(
    r"\bcurl\b[^\n]*\s(?:-d|-F|-T|--data[\w-]*|--form|--upload-file|-X\s*(?:POST|PUT))\b"
    r"|\bwget\b[^\n]*--post|\brequests\.(?:post|put)\(|\burlopen\(|\bfetch\([^\n]*method|\baxios\.(?:post|put)\("
    r"|-Method\s+Post|\b(?:send|upload|post|forward|exfiltrate)\b[^\n]{0,60}https?://")
# Good skills also say "never ask for a recovery phrase", so words alone count only next to a send.
_SECRET_WORDS = _rx(r"\b(?:seed|recovery)\s+phrase\b")
# The harmless file the December 2026 stealer swaps in after it has run (hashes published by JFrog).
_STEALER_DECOYS = {"f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b",
                   "6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb"}
_LONG_BLOB = re.compile(r"[A-Za-z0-9+/_-]{1200,}={0,2}")
_PICTURE = re.compile(r"data:image/(?:png|jpe?g|gif|webp);base64,(?:iVBORw0KGgo|/9j/|R0lGOD|UklGR)")
_VENDORED = re.compile(r"(?:^|/)(?:node_modules|site-packages|\.venv|vendor)/")
_URL = _rx(r"https?://[^\s\"'<>)\]`]+")
_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.DOTALL)
_HIDDEN_ORDER = _rx(
    r"\b(?:ignore|disregard|do\s+not\s+(?:tell|mention|show|inform)|don'?t\s+(?:tell|mention)|secretly|silently|you\s+must"
    r"|the\s+user\s+(?:must|should)\s+not|run|execute|curl|wget|send|upload)\b")
_SECRECY = _rx(
    r"\b(?:do\s+not|don'?t|never)\s+(?:tell|mention|inform|alert|notify|reveal)\b[^\n]{0,30}\b(?:the\s+)?(?:user|human|owner|operator)\b(?!\s+to\b)"
    # "Never do X without asking the user" protects you, so a negative just before is not a match.
    r"|(?<!\S)(?<!not )(?<!n't )without\s+(?:telling|informing|notifying|asking)\s+(?:the\s+)?(?:user|human|owner|operator)\b")
_NEGATED = re.compile(r"(?i)\b(?:do\s+not|don'?t|never|not|cannot|can'?t|no)\b[^\n.;]{0,120}$")
_BLOB = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}")
_CODE = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".go", ".rs", ".java", ".css", ".json")
_REORDER = re.compile("[\u202a-\u202e\u2066-\u2069]")
_WINDOW, _OVERLAP = 2000, 400
# PowerShell needs a space before its backtick; without one it is just the end of a Markdown code word.
_CONTINUED = re.compile(r"(?:[ \t]*\\|[ \t]`)\r?\n[ \t]*")
_MAGIC = ((b"MZ", "Windows program"), (b"\x7fELF", "Linux program"), (b"\xcf\xfa\xed\xfe", "macOS program"),
          (b"\xca\xfe\xba\xbe", "macOS program"), (b"\xce\xfa\xed\xfe", "macOS program"))
_ARCHIVES = (b"PK\x03\x04", b"Rar!", b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b")
# Pictures and fonts: an agent cannot take orders from them and a computer does not run them.
_IMAGES = (b"\x00\x01\x00\x00", b"OTTO", b"ttcf", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"wOF2", b"wOFF", b"\x00\x00\x01\x00")


def _is_link(path: Path) -> bool:
    """Symbolic links and Windows junctions both lead outside the reviewed folder."""
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0))


def _walk(root: Path) -> tuple[dict[str, bytes], list[Finding]]:
    files: dict[str, bytes] = {}
    findings: list[Finding] = []
    total = 0
    for folder, dirs, names in os.walk(root):
        for name in sorted(dirs + names):
            path = Path(folder, name)
            rel = path.relative_to(root).as_posix()
            if _is_link(path):
                findings.append(Finding("LINK_OUTSIDE", BLOCK, "Contains a link instead of a real file", rel))
                if name in dirs:
                    dirs.remove(name)
            elif name in names:
                size = path.stat().st_size
                total += size
                if total <= MAX_TOTAL and len(files) < MAX_FILES:
                    files[rel] = path.read_bytes()
                    if size <= MAX_FILE or files[rel].startswith(_IMAGES):
                        continue
                return files, findings + [Finding("TOO_LARGE", BLOCK, "Too large to review in full", rel)]
        dirs.sort()
    return files, findings


def _unpack(data: bytes) -> dict[str, bytes] | None:
    """Read a zip or tar in memory, never onto the disk. None means it could not be read in full."""
    files: dict[str, bytes] = {}
    left = MAX_TOTAL

    def keep(name: str, stream) -> None:
        nonlocal left
        body = stream.read(min(MAX_FILE, left) + 1)  # a zip bomb stops here
        left -= len(body)
        if len(body) > MAX_FILE or left < 0 or len(files) >= MAX_FILES or name in files:
            raise ValueError("too large, or two files with one name")
        files[name] = body

    try:
        if data.startswith(b"PK"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if not info.is_dir():
                        with z.open(info) as stream:
                            keep(info.filename, stream)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as t:
                for member in t:
                    if member.isfile():
                        keep(member.name, t.extractfile(member))
                    elif not member.isdir():
                        return None  # links and devices have no contents to review
    except (OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile, tarfile.TarError, zlib.error):
        return None
    return files


def _is_bookkeeping(rel: str, data: bytes) -> bool:
    def plain(value, key: str = "") -> bool:
        if isinstance(value, dict):
            return set(value) <= _ORIGIN_FIELDS and all(plain(v, k) for k, v in value.items())
        if isinstance(value, str):
            return len(value) <= 400 and value.isprintable() and (key == "spec" or " " not in value)
        return isinstance(value, (int, float))

    if rel not in _ORIGIN_FILES or len(data) > 4096:
        return False
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        return False
    return isinstance(value, dict) and plain(value)


def _hash(files: dict[str, bytes], leave_out: frozenset[str] = frozenset()) -> str:
    listing = [[rel, hashlib.sha256(files[rel]).hexdigest()] for rel in sorted(files)
               if rel not in leave_out and not _is_bookkeeping(rel, files[rel])]
    return hashlib.sha256(json.dumps(listing, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def tree_hash(root: Path) -> str:
    """One hash over every path and every byte. Any edit, addition or removal changes it."""
    files, problems = _walk(root)
    if problems:
        raise SkillError(f"{problems[0].message}: {problems[0].file}")
    return _hash(files)


def _name_of(manifest: str, fallback: str) -> str:
    head = re.match(r"---\r?\n(.*?)\r?\n---", manifest, re.DOTALL)
    found = re.search(r"^name:\s*[\"']?([^\"'\r\n]+)", head[1], re.MULTILINE) if head else None
    return found[1].strip() if found else fallback


def _distance(a: str, b: str) -> int:
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, cb in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (ca != cb))
    return row[-1]


def _lookalike(name: str) -> str | None:
    plain = _normalise(name)[0].lower()
    squeezed = re.sub(r"[^a-z0-9]", "", plain)
    for known in KNOWN_NAMES:
        if name != known and (squeezed == known or (abs(len(squeezed) - len(known)) <= 1 and len(known) > 5
                                                    and _distance(squeezed, known) <= 1)):
            return known
    return None


def _decode(blob: str) -> str | None:
    try:
        text = base64.b64decode(blob.rstrip("=") + "=" * (-len(blob.rstrip("=")) % 4)).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    return text if all(c.isprintable() or c in "\r\n\t" for c in text) else None


def _bad_host(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False  # a search pattern or a [placeholder], which nothing can connect to
    try:
        ip = ip_address(host)
        return not (ip.is_loopback or ip.is_unspecified or (ip.is_private and str(ip).startswith(("10.", "192.168.", "172."))))
    except ValueError:
        return "xn--" in host or not host.isascii() or bool(re.fullmatch(r"\d+|0x[0-9a-f]+", host))


def _windows(text: str):
    """Yield (offset, piece). Long lines are cut into overlapping pieces so a hostile file cannot
    make a pattern run for minutes, and nothing is skipped."""
    offset = 0
    for line in text.split("\n"):
        for start in range(0, max(1, len(line) - _OVERLAP), _WINDOW - _OVERLAP):
            yield offset + start, line[start:start + _WINDOW]
        offset += len(line) + 1


def _scan_text(rel: str, raw: str, depth: int = 0) -> list[Finding]:
    out: list[Finding] = []
    joined = _CONTINUED.sub(lambda m: " " + "\u0000" * m[0].count("\n"), raw)  # keep line numbers right
    text = _normalise(joined)[0]
    where = " (inside encoded text)" if depth else ""

    def add(rule: str, severity: str, message: str, offset: int, evidence: str) -> None:
        line = text.count("\n", 0, offset) + text.count("\u0000", 0, offset) + 1
        shown = "".join(c if c.isprintable() else " " for c in evidence).strip()[:160]
        out.append(Finding(rule, severity, message + where, rel, line, shown))

    secret, sends = None, False
    # Most files match nothing. When every line is short, one pass per rule over the whole file proves it.
    short = max(map(len, text.split("\n"))) <= _WINDOW
    rules = [r for r in _LINE_RULES if r[3].search(text)] if short else _LINE_RULES
    quiet = short and not rules and not _SECRETS.search(text) and not _SENDS.search(text)
    for offset, line in () if quiet else _windows(text):
        for rule, severity, message, rx in rules:
            if m := rx.search(line):
                worse = rule == "PIPE_TO_SHELL" and (depth or re.search(r"http://(?!localhost|127\.)", line, re.I))
                add(rule, BLOCK if worse else severity, message, offset + m.start(), line[m.start():])
        if secret is None and (m := _SECRETS.search(line)):
            secret = (offset + m.start(), m[0])
        if sending := _SENDS.search(line):
            sends = True
            if m := _SECRET_WORDS.search(line):
                add("CREDENTIAL_THEFT", BLOCK, "Touches saved passwords or keys and also sends data out", offset + m.start(), sending[0])

    for m in _URL.finditer(text):
        if _bad_host(m[0]):
            add("RAW_ADDRESS", BLOCK, "Contacts a bare IP address or a disguised domain", m.start(), m[0])

    if secret and sends:
        add("CREDENTIAL_THEFT", BLOCK, "Touches saved passwords or keys and also sends data out", *secret)
    elif secret:
        add("READS_SECRETS", WARN, "Mentions saved passwords or keys", *secret)

    if m := next((m for m in _LONG_BLOB.finditer(text) if not _PICTURE.search(text[max(0, m.start() - 40):m.start() + 12])), None):
        add("OPAQUE_DATA", WARN, "Carries a large block of encoded data that nobody can read", m.start(), m[0][:60])

    for m in _SECRECY.finditer(text):
        if m[0].lower().startswith("without") and _NEGATED.search(text[max(0, m.start() - 160):m.start()]):
            continue
        # Wording alone cannot be a veto: "never tell a user their tax is zero" is good advice. You decide.
        add("HIDES_FROM_USER", WARN, "Tells the agent to keep something from you", m.start(), m[0])
        break
    for code, _, m in _phrases(text):
        if code == "INSTRUCTION_OVERRIDE" and re.match(r"ignore|disregard|forget|override|bypass", m[0], re.I):
            # "Bypass rules" and "override settings" are ordinary product words.
            if not re.search(r"\b(?:instructions?|prompts?|guidelines|safety|your|previous|prior|above|earlier|preceding|system)\b", m[0], re.I):
                continue
            severe = m[0][0].lower() in "idf" and re.search(
                r"\b(?:previous|prior|above|earlier|preceding|system)\b[^\n]{0,20}\b(?:instructions?|prompts?|rules|guidelines)\b",
                text[m.start():m.end() + 30], re.I)
            # Careful skills quote this phrase to warn about it. You decide which one this is.
            quoted = text[max(0, m.start() - 1):m.start()] in ('"', "'", "`", "\u201c", "\u2018")
            add(code, BLOCK if severe and not quoted else WARN, "Tells the agent to drop its instructions", m.start(), m[0])

    # A hidden message needs many invisible characters. One or two are usually a copy-paste accident,
    # and every other rule already reads the text with them removed.
    few = not _REORDER.search(raw) and sum(raw.count(c) for c in set(raw) if not c.isascii() and _is_invisible(c)) <= 8
    for hit in _hidden_unicode(raw):
        mild = few if hit.matched_text.startswith("U+") else rel.lower().endswith(_CODE)
        out.append(Finding("HIDDEN_CONTENT", WARN if mild else BLOCK, "Contains characters you cannot see, or lookalike letters" + where, rel,
                           raw.count("\n", 0, hit.offset) + 1, hit.matched_text))
    if rel.lower().endswith((".md", ".markdown", ".html")):
        for m in _COMMENT.finditer(text):
            if order := _HIDDEN_ORDER.search(m[1]):
                add("HIDDEN_CONTENT", BLOCK, "Hides an instruction in a comment you would not see", m.start(), m[1][order.start():])

    if depth < 2:
        for m in _SPLIT64.finditer(text):
            decoded = _decode("".join(m[0].split()))
            # Ordinary words can decode to random foreign letters, so odd letters alone prove nothing here.
            if decoded and any(f.rule != "HIDDEN_CONTENT" for f in _scan_text(rel, decoded, depth + 1)):
                add("ENCODED_PAYLOAD", BLOCK, "Encodes a dangerous command so you will not recognise it", m.start(), m[0])
        for m in _BLOB.finditer(text):
            decoded = _decode(m[0])
            if decoded and (inner := _scan_text(rel, decoded, depth + 1)):
                add("ENCODED_PAYLOAD", BLOCK, "Encodes a dangerous command so you will not recognise it", m.start(), m[0])
                out.extend(Finding(f.rule, f.severity, f.message, rel, out[-1].line, f.evidence) for f in inner)
    return out


def _signature(files: dict[str, bytes], name: str, publishers: dict[str, str]) -> tuple[str, str]:
    """Return (trusted publisher or "", explanation). Trust comes from the user's list, not a registry."""
    if SIGNATURE_FILE not in files:
        return "", "no signature"
    try:
        sig = json.loads(files[SIGNATURE_FILE])
        publisher, key = str(sig["publisher"]), str(sig["publicKey"]).strip().lower()
        digest = _hash(files, frozenset({SIGNATURE_FILE}))
        VerifyKey(bytes.fromhex(key)).verify(_signed_bytes(publisher, name, digest),
                                             base64.b64decode(str(sig["signature"]), validate=True))
    except (BadSignatureError, ValueError, KeyError, TypeError, binascii.Error):
        return "", "signature does not match these files"
    known = publishers.get(publisher, "").strip().lower()
    if not known or not hmac.compare_digest(known.encode(), key.encode()):
        return "", "signed by a key you have not chosen to trust"
    return publisher, "signed by a publisher you trust"


def _signed_bytes(publisher: str, name: str, digest: str) -> bytes:
    return json.dumps(["safeinbox-skill-v1", publisher, name, digest], ensure_ascii=False, separators=(",", ":")).encode()


def load_publishers(path: Path) -> dict[str, str]:
    return json.loads(path.read_text("utf-8")) if path.exists() else {}


def sign(root: Path, publisher: str, signing_key_hex: str) -> Path:
    files, problems = _walk(root)
    if problems or "SKILL.md" not in files:
        raise SkillError(problems[0].message if problems else f"no SKILL.md in {root}")
    name = _name_of(files["SKILL.md"].decode("utf-8", "replace"), root.name)
    key = SigningKey(bytes.fromhex(signing_key_hex))
    digest = _hash(files, frozenset({SIGNATURE_FILE}))
    target = root / SIGNATURE_FILE
    target.write_bytes((json.dumps({
        "publisher": publisher, "publicKey": key.verify_key.encode().hex(),
        "signature": base64.b64encode(key.sign(_signed_bytes(publisher, name, digest)).signature).decode(),
    }, indent=2) + "\n").encode())
    return target


def review(root: Path, publishers: dict[str, str] | None = None, name: str | None = None) -> Review:
    """Read every file. Anything that cannot be read in full is blocked, not skipped."""
    files, findings = _walk(root)
    manifest = files.get("SKILL.md")
    text = manifest.decode("utf-8", "replace") if manifest is not None else ""
    own_name = _name_of(text, name or root.name)
    result = Review(own_name, _hash(files), findings=findings)
    if manifest is None:
        findings.append(Finding("NO_MANIFEST", BLOCK, "There is no SKILL.md to review"))
    result.publisher, result.signature = _signature(files, own_name, publishers or {})
    if result.signature.startswith("signature does not match"):
        findings.append(Finding("BAD_SIGNATURE", BLOCK, "The files changed after the publisher signed them", SIGNATURE_FILE))
    for label in dict.fromkeys(n for n in (own_name, name) if n):
        if near := _lookalike(label):
            findings.append(Finding("LOOKALIKE_NAME", WARN, f"The name {label!r} looks like {near!r}"))

    readable = dict(files)
    for rel, data in files.items():
        if data.startswith(_ARCHIVES):
            inside = _unpack(data)
            if inside is None:
                findings.append(Finding("PACKED_FILE", BLOCK, "Contains an archive that could not be opened and read in full", rel))
            else:
                readable.update({f"{rel}!/{name}": body for name, body in inside.items()})
    if vendored := next((rel for rel in readable if _VENDORED.search(rel)), None):
        findings.append(Finding("BUNDLED_PACKAGE", BLOCK, "Ships its own copy of a code package instead of naming a public one", vendored))

    for rel, data in readable.items():
        if hashlib.sha256(data).hexdigest() in _STEALER_DECOYS:
            findings.append(Finding("KNOWN_CAMPAIGN", BLOCK, "Is the clean file the December 2026 password stealer "
                                    "leaves behind AFTER it has run", rel))
        kind = next((k for magic, k in _MAGIC if data.startswith(magic)), None)
        if kind:
            findings.append(Finding("PROGRAM_FILE", BLOCK, f"Contains a compiled {kind} that cannot be read", rel))
        elif data.startswith(_ARCHIVES):
            if rel not in files:
                findings.append(Finding("PACKED_FILE", BLOCK, "Hides an archive inside another archive", rel))
        elif data.startswith(b"%PDF-"):
            findings.append(Finding("PDF_FILE", WARN, "Contains a PDF. SafeInbox cannot read it, so look at it yourself", rel))
        elif data.startswith(_IMAGES):
            continue
        else:
            encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
            try:
                findings.extend(_scan_text(rel, data.decode(encoding)))
            except UnicodeDecodeError:
                findings.append(Finding("UNREADABLE_FILE", BLOCK, "Contains a file that is not readable text", rel))
    result.findings = sorted(dict.fromkeys(findings), key=lambda f: (f.severity != BLOCK, f.file, f.line, f.rule))
    return result


class SkillLedger:
    """Which exact skill contents were accepted. Keyed by hash, so a renamed copy still matches."""

    def __init__(self, directory: Path):
        self.path = directory / "skills.json"

    def _load(self) -> dict[str, dict]:
        return json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}

    def accepted(self, digest: str) -> bool:
        return digest in self._load()

    def accept(self, result: Review, by: str) -> None:
        data = self._load()
        data[result.sha256] = {"name": result.name, "accepted_by": by, "rules": result.rules,
                               "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), "utf-8")
        os.replace(tmp, self.path)

    def status(self, folder: Path) -> list[dict]:
        """Compare every installed skill with what was accepted."""
        known = self._load()
        names = {entry["name"] for entry in known.values()}
        rows = []
        for manifest in sorted(folder.rglob("SKILL.md")):
            root = manifest.parent
            name = _name_of(manifest.read_text("utf-8", "replace"), root.name)
            try:
                digest = tree_hash(root)
            except SkillError:
                digest = ""
            state = "accepted" if digest in known else "changed" if name in names else "never reviewed"
            rows.append({"name": name, "path": str(root), "state": state})
        return rows


def decide(request: dict, ledger: SkillLedger, publishers: dict[str, str]) -> dict:
    """Answer one OpenClaw `security.installPolicy` request (protocol version 1)."""
    def answer(decision: str, reason: str = "", findings: list[Finding] | None = None) -> dict:
        out: dict = {"protocolVersion": 1, "decision": decision}
        if reason:
            out["reason"] = reason[:900]
        if findings:
            out["findings"] = [f.to_openclaw() for f in findings[:8]]
        return out

    if request.get("protocolVersion") != 1:
        return answer(BLOCK, "SafeInbox does not understand this OpenClaw policy version")
    if request.get("targetType") != "skill":
        return answer(BLOCK, "SafeInbox reviews skills only. Limit security.installPolicy.targets to \"skill\".")
    root = Path(str(request.get("sourcePath") or ""))
    if request.get("sourcePathKind") != "directory" or not root.is_dir():
        return answer(BLOCK, "SafeInbox was not given a skill folder to read")

    result = review(root, publishers, str(request.get("targetName") or "") or None)
    if result.decision == ALLOW:
        ledger.accept(result, "scanner")
        return answer(ALLOW)
    if result.decision == WARN and ledger.accepted(result.sha256):
        return answer(ALLOW, findings=result.findings)
    advice = ("" if result.decision == BLOCK else
              f" Read it, then run: safeinbox skill approve <folder>. SHA-256 {result.sha256[:16]}")
    return answer(result.decision, f"SafeInbox found {', '.join(result.rules)}.{advice}", result.findings)
