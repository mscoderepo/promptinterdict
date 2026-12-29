"""Public result types."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Action(StrEnum):
    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"


class Source(StrEnum):
    """Where the text came from. Everything except ``user`` is untrusted content."""

    USER = "user"
    DOCUMENT = "document"
    WEB = "web"
    EMAIL = "email"
    TOOL = "tool"


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule match.

    ``start`` and ``end`` are offsets into the text passed to ``scan``. For text that was
    decoded or unescaped, they cover the encoded region it came from.
    """

    rule: str
    category: str
    reason: str
    matched: str
    start: int
    end: int
    view: str
    hidden: bool
    weight: float

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__slots__}


@dataclass(frozen=True, slots=True)
class ScanResult:
    action: Action
    score: float
    source: Source
    findings: tuple[Finding, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.action is Action.ALLOW

    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "score": self.score,
            "source": self.source.value,
            "findings": [f.to_dict() for f in self.findings],
        }
