"""Shared dataclasses. No behaviour beyond trivial helpers lives here."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TrustStatus(str, Enum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class TrustBadge:
    status: TrustStatus
    sender: str
    reason: str

    @property
    def verified(self) -> bool:
        return self.status is TrustStatus.VERIFIED

    @property
    def label(self) -> str:
        return self.status.name


@dataclass(frozen=True)
class Message:
    source: str
    sender: str
    subject: str
    date: str
    text: str                     # visible text: the only body the LLM may see
    scan_surface: str             # superset of everything above plus raw HTML
    attachments: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScanHit:
    code: str
    severity: Severity
    matched_text: str
    offset: int

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "severity": self.severity.value,
                "matched_text": self.matched_text, "offset": self.offset}


@dataclass(frozen=True)
class ScanResult:
    hits: tuple[ScanHit, ...] = ()

    @property
    def clean(self) -> bool:
        return not self.hits

    @property
    def codes(self) -> list[str]:
        return sorted({h.code for h in self.hits})


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any]


@dataclass(frozen=True)
class LLMReply:
    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()


@dataclass
class TriageItem:
    """One email's path through barriers 1 and 2."""
    source: str
    badge: TrustBadge
    encrypted: bool
    message: Message | None = None
    scan: ScanResult = field(default_factory=ScanResult)
    quarantine_codes: list[str] = field(default_factory=list)

    @property
    def quarantined(self) -> bool:
        return bool(self.quarantine_codes)
