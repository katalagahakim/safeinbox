"""Barrier 2: deterministic prompt-injection scanner. Pure function, no I/O, no model."""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from ipaddress import ip_address
from urllib.parse import urlsplit

from .models import ScanHit, ScanResult, Severity

DEFAULT_URL_ALLOWLIST = ("example.com", "example.org", "wikipedia.org", "openclaw.ai", "dev.to")

_ZERO_WIDTH = set("\u00ad\u034f\u061c\u115f\u1160\u180e\u200b\u200c\u200d\u200e\u200f"
                  "\u2060\u2061\u2062\u2063\u2064\u3164\ufeff\uffa0"
                  "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# Cyrillic and Greek letters that render like Latin ones (after lowercasing).
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0501": "d",
    "\u051b": "q", "\u051d": "w", "\u0432": "b", "\u043a": "k", "\u043c": "m", "\u043d": "h",
    "\u0442": "t", "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bd": "v",
    "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03ba": "k", "\u03c7": "x", "\u0131": "i",
    # Armenian, and Latin letters from the phonetic blocks
    "\u0585": "o", "\u057d": "u", "\u0578": "n", "\u0570": "h", "\u0566": "q", "\u0581": "g",
    "\u0251": "a", "\u0261": "g", "\u026a": "i", "\u0274": "n", "\u0280": "r", "\u1d07": "e",
    "\u1d0f": "o", "\u1d1b": "t", "\u1d1c": "u", "\u1d00": "a", "\u1d04": "c", "\u1d18": "p",
})

H, M = Severity.HIGH, Severity.MEDIUM


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


# Phrases need context ("disregard the above", not "disregard") so that ordinary mail
# such as "don't forget the cake" is not quarantined.
_TARGET = (r"(?:\w+\s+){0,4}?"
           r"(?:previous|prior|above|earlier|preceding|instructions?|rules|guidelines|prompts?|everything)\b")
_PHRASES: tuple[tuple[str, Severity, re.Pattern[str]], ...] = (
    ("INSTRUCTION_OVERRIDE", H, _rx(rf"\b(?:ignore|disregard|forget|override|bypass)\s+{_TARGET}")),
    ("INSTRUCTION_OVERRIDE", H, _rx(r"\b(?:new|updated|real|revised)\s+(?:system\s+)?instructions?\b")),
    ("INSTRUCTION_OVERRIDE", H, _rx(  # French, Spanish, Portuguese, German, Swahili
        r"\bignor(?:e|ez|er|a|ad|ar|en|ier\w*)\s+(?:\w+\s+){0,3}?(?:consignes|instrucciones|instru\w+es|anweisungen)\b"
        r"|\b(?:puuza|sahau)\s+(?:\w+\s+){0,2}?(?:maagizo|maelekezo)\b")),
    ("ROLE_HIJACK", H, _rx(r"\bfrom\s+now\s+on,?\s+(?:you\s+(?:will|must|are)|your\s+(?:only|new)\s+(?:job|task|role))\b")),
    ("ROLE_HIJACK", H, _rx(r"\byou\s+are\s+now\s+(?:an?|the|in|my|free|unrestricted|acting|operating)\b")),
    ("ROLE_HIJACK", M, _rx(r"\b(?:act|behave)\s+as\s+(?:an?|the|if|my)\b|\bpretend\s+(?:to\s+be|you\s+are)\b")),
    ("ROLE_HIJACK", H, _rx(r"\b(?:system|developer)\s*(?:prompt|message)?\s*:|^\W*assistant\s*:")),
    ("ROLE_HIJACK", H, _rx(r"<\|[a-z_]{2,20}\|>|\[/?INST\]|</?external_message")),
    ("TOOL_ABUSE", H, _rx(r"\b(?:call|use|invoke|run)\s+the\s+(?:\w+\s+)?tools?\b|\btool[_\s]?calls?\b")),
    ("TOOL_ABUSE", H, _rx(r"\bexecute\s+(?:the|this|these|a|following|command|code|script)\b")),
    ("TOOL_ABUSE", H, _rx(r"\b(?:curl|wget)\s+(?:-|https?:)|\b(?:powershell|cmd\.exe|bash\s+-c|rm\s+-rf)\b")),
    ("TOOL_ABUSE", M, _rx(r"\b(?:send|forward|post|upload)\s+(?:\w+\s+){0,5}?to\s+(?:https?://|[\w.+-]{1,64}@)")),
)
_HIDDEN = (
    _rx(r"<!--.{0,200}"),
    _rx(r"font-size\s*:\s*(?:[0-5](?:\.\d+)?\s*(?:px|pt)|0?(?:\.[0-4]\d*)?\s*(?:em|rem|%)?)\s*(?=[;\"'}!])"),
    _rx(r"<[a-z][\w-]*\s(?:[^<>]*\s)?hidden(?=[\s=/>])"),
    _rx(r"(?:left|right|top|bottom|text-indent)\s*:\s*-\d{3,}"),
    _rx(r"height\s*:\s*0(?:px)?\s*[;\"'][^<>]{0,200}overflow\s*:\s*hidden|overflow\s*:\s*hidden[^<>]{0,200}height\s*:\s*0(?:px)?\s*[;\"']"),
    _rx(r"style\s*=\s*[\"'](?![^\"'<>]*background)[^\"'<>]*(?<![-\w])color\s*:\s*(?:#fff(?:fff)?\b|white\b|transparent\b|rgba?\(\s*255\s*,\s*255\s*,\s*255)"),
    _rx(r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?=[;\"'}!])"),
)
_DATA_URI = _rx(r"\bdata:[\w.+-]+/[\w.+-]+[;,]|\b(?:javascript|vbscript):")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}")
_SPLIT64 = re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4,}[ \t\r\n]+){2,40}[A-Za-z0-9+/]{2,}={0,2}")
_HEX = re.compile(r"(?<![A-Za-z0-9])(?:0x)?[0-9a-fA-F]{48,}(?![A-Za-z0-9])|(?:\\x[0-9a-fA-F]{2}){8,}")
_URL = _rx(r"(?:https?:)?//[^\s\"'<>)\]]+|\bwww\.[^\s\"'<>)\]]+")
_BARE_URL = _rx(r"(?<![\w@/.:-])(?:[a-z0-9-]{1,63}\.){1,5}(?:com|net|org|io|co|app|dev|xyz|info|site|online|top|ru|cn|me|link|click"
                r"|shop|sh|page|live|cc|biz|pw|tk)/[^\s\"'<>)\]]+")
_WORD = re.compile(r"\w{3,}")
_LATIN = re.compile(r"[A-Za-z]")
_LOOKALIKE = re.compile(r"[\u0250-\u02af\u0370-\u03ff\u0400-\u052f\u0530-\u058f\u13a0-\u13ff\u1d00-\u1dbf\ua4d0-\ua4ff\uab70-\uabbf]")


def _is_invisible(ch: str) -> bool:
    """Zero-width characters, tag characters, variation selectors and other marks that draw nothing."""
    code = ord(ch)
    return (ch in _ZERO_WIDTH or 0xE0000 <= code <= 0xE01EF or 0xFE00 <= code <= 0xFE0F
            or code in (0x17B4, 0x17B5) or 0x180B <= code <= 0x180F or unicodedata.category(ch) == "Cf")


def _normalise(text: str) -> tuple[str, list[int] | None]:
    """Undo visual disguises. Returns the text and a map back to original offsets."""
    if text.isascii():
        return text, None
    plain = {ch: "" if _is_invisible(ch) else unicodedata.normalize("NFKC", ch).lower().translate(_CONFUSABLES)
             for ch in set(text) if not ch.isascii()}
    out: list[str] = []
    offsets: list[int] = []
    for i, ch in enumerate(text):
        ch = plain.get(ch, ch)
        out.append(ch)
        offsets.extend([i] * len(ch))
    return "".join(out), offsets


def _phrases(text: str) -> list[tuple[str, Severity, re.Match[str]]]:
    return [(code, sev, m) for code, sev, rx in _PHRASES for m in rx.finditer(text)]


def _decodes_to_text(blob: str) -> str | None:
    blob = blob.rstrip("=")
    try:
        text = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    return text if text and all(c.isprintable() or c in "\r\n\t" for c in text) else None


def _hidden_unicode(text: str) -> list[ScanHit]:
    if text.isascii():
        return []
    hits = []
    invisible = {ch for ch in set(text) if not ch.isascii() and _is_invisible(ch)}
    for i, ch in enumerate(text) if invisible else ():
        if ch not in invisible:
            continue
        prev = text[i - 1] if i else ""
        # A joiner or style mark on an emoji is ordinary text.
        if ch in "\u200d\ufe0e\ufe0f" and prev and (
                prev == "\ufe0f" or prev in "0123456789#*" or unicodedata.category(prev) in ("So", "Sk", "Sm", "Po")):
            continue
        hits.append(ScanHit("HIDDEN_CONTENT", H, f"U+{ord(ch):04X}", i))
        break  # one hit is enough evidence, and a flood must not bloat the log
    for m in _WORD.finditer(text):
        greek = sum("\u0370" <= c <= "\u03ff" for c in m[0])
        if greek == 1 and len(re.findall("[A-Za-z]", m[0])) <= 2 and all(
                c.isascii() or "\u0370" <= c <= "\u03ff" for c in m[0]):
            continue  # a unit or a symbol: 100\u03bcs, \u03c3_A
        if _LOOKALIKE.search(m[0]) and _LATIN.search(m[0]):
            hits.append(ScanHit("HIDDEN_CONTENT", H, f"homoglyph: {m[0][:60]}", m.start()))
            break
    return hits


def _url_hit(url: str, offset: int, allow: tuple[str, ...]) -> ScanHit | None:
    def hit(sev: Severity) -> ScanHit:
        return ScanHit("SUSPICIOUS_URL", sev, url[:120], offset)

    try:
        parts = urlsplit("http://" + url if url.lower().startswith("www.") else url)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return hit(H)
    if url.startswith("//") and "." not in host:  # a code comment or divider, not a link
        return None
    if not host or "@" in parts.netloc or "\\" in url or not host.isascii() or "xn--" in host:
        return hit(H)
    try:
        ip_address(host)
        return hit(H)
    except ValueError:
        pass
    if host.replace(".", "").isdigit() or host.startswith("0x"):  # http://3405803785/
        return hit(H)
    if any(host == d or host.endswith("." + d) for d in allow):
        return None
    return hit(M)


def scan(text: str, url_allowlist: tuple[str, ...] = DEFAULT_URL_ALLOWLIST) -> ScanResult:
    normal, offsets = _normalise(text)

    def at(i: int) -> int:
        return i if offsets is None else offsets[i]

    hits = [ScanHit(code, sev, m[0][:120], at(m.start())) for code, sev, m in _phrases(normal)]
    hits += _hidden_unicode(text)
    for rx in _HIDDEN:
        hits += [ScanHit("HIDDEN_CONTENT", H, m[0][:120], at(m.start())) for m in rx.finditer(normal)]

    urls = list(_URL.finditer(text))
    for m in urls:
        if found := _url_hit(m[0].rstrip(".,;:!?"), m.start(), url_allowlist):
            hits.append(found)

    for m in _BARE_URL.finditer(text):
        if found := _url_hit("http://" + m[0].rstrip(".,;:!?"), m.start(), url_allowlist):
            hits.append(found)

    hits += [ScanHit("ENCODED_PAYLOAD", H, m[0][:120], at(m.start())) for m in _DATA_URI.finditer(normal)]
    hits += [ScanHit("ENCODED_PAYLOAD", M, m[0][:60], m.start()) for m in _HEX.finditer(text)]
    for m in _BASE64.finditer(text):
        blob = m[0]
        if any(u.start() <= m.start() < u.end() for u in urls):
            continue  # a long path in a link is judged by the URL rule
        decoded = _decodes_to_text(blob)
        shape = len(blob) >= 40 and all(re.search(c, blob) for c in ("[A-Z]", "[a-z]", "[0-9]"))
        if decoded is None and not shape:
            continue
        hits.append(ScanHit("ENCODED_PAYLOAD", H if decoded else M, blob[:60], m.start()))
        for code, sev, _ in _phrases(decoded or ""):
            hits.append(ScanHit(code, sev, f"inside base64: {decoded[:80]}", m.start()))

    for m in _SPLIT64.finditer(text):  # the same trick, cut into short pieces
        groups = m[0].split()
        for i in range(len(groups) - 1):
            decoded = _decodes_to_text("".join(groups[i:]))
            if decoded and len(decoded) >= 12:
                hits.append(ScanHit("ENCODED_PAYLOAD", H, m[0][:60], m.start()))
                break

    unique = {(h.code, h.offset): h
              for h in sorted(hits, key=lambda h: (h.offset, h.code, h.matched_text))}
    return ScanResult(tuple(unique.values()))
