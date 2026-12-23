"""Email parsing with the stdlib. Produces the LLM text and the wider scan surface."""
from __future__ import annotations

from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser

from .models import Message

_SKIP = {"script", "style", "head", "title", "template"}
_BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "table", "blockquote"}


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP:
            self._skip += 1
        elif tag in _BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in _SKIP:
            self._skip = max(0, self._skip - 1)
        elif tag in _BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(html: str) -> str:
    parser = _Text()
    parser.feed(html)
    parser.close()
    lines = (" ".join(line.split()) for line in "".join(parser.parts).splitlines())
    return "\n".join(line for line in lines if line)


def _content(part) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeError):  # unknown or lying charset
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def parse_email(raw: bytes, source: str) -> Message:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    plain: list[str] = []
    html: list[str] = []
    attachments: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        kind = part.get_content_type()
        if part.get_filename() or part.get_content_disposition() == "attachment":
            attachments.append(part.get_filename() or "unnamed")
        elif kind == "text/html":
            html.append(_content(part))
        elif kind.startswith("text/"):
            plain.append(_content(part))
        else:
            attachments.append(kind)
    rendered = [html_to_text(h) for h in html]
    # An HTML-only trap behind innocent plain text is still scanned below.
    text = "\n".join(plain).strip() or "\n".join(rendered).strip()
    # One line each, so an encoded newline cannot forge extra header lines for the model.
    sender, subject, date = (" ".join(str(msg.get(h, "")).split()) for h in ("From", "Subject", "Date"))
    surface = "\n".join([subject, sender, date, *attachments, *plain, *html, *rendered])
    return Message(source, sender, subject, date, text, surface, tuple(attachments))
