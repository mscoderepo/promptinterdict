"""Policy: how findings turn into a decision."""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .models import Source
from .rules import RULES

_DEFAULT_SOURCES = {
    Source.USER: 1.0,
    Source.DOCUMENT: 1.2,
    Source.EMAIL: 1.25,
    Source.WEB: 1.3,
    Source.TOOL: 1.3,
}
_MAX_CHARS = 1_000_000
_CLASSIFIER_FLAG = 0.8
_CLASSIFIER_BLOCK = 0.96
_CLASSIFIER_MAX_CHARS = 100_000
_KNOWN_RULES = frozenset(rule.id for rule in RULES)


class PolicyError(ValueError):
    """The policy file is missing, malformed or contains an unknown or unsafe value."""


@dataclass(frozen=True, slots=True)
class Policy:
    flag: float = 0.4
    block: float = 0.7
    sources: Mapping[Source, float] = field(
        default_factory=lambda: MappingProxyType(dict(_DEFAULT_SOURCES))
    )
    disabled: frozenset[str] = frozenset()
    weights: Mapping[str, float] = field(default_factory=dict)
    max_chars: int = _MAX_CHARS
    soften_quoted: bool = True
    classifier_flag: float = _CLASSIFIER_FLAG
    classifier_block: float = _CLASSIFIER_BLOCK
    classifier_max_chars: int = _CLASSIFIER_MAX_CHARS

    def __post_init__(self) -> None:
        if not 0 < self.flag <= self.block <= 1:
            raise PolicyError("thresholds must satisfy 0 < flag <= block <= 1")
        if self.max_chars < 1 or self.classifier_max_chars < 1:
            raise PolicyError("max_chars must be at least 1")
        if not 0 < self.classifier_flag <= self.classifier_block <= 1:
            raise PolicyError("classifier thresholds must satisfy 0 < flag <= block <= 1")
        if set(self.sources) != set(Source) or any(v <= 0 for v in self.sources.values()):
            raise PolicyError("every source needs a multiplier above 0")
        unknown = (self.disabled | set(self.weights)) - _KNOWN_RULES
        if unknown:
            raise PolicyError(f"unknown rule: {', '.join(sorted(unknown))}")
        if any(not 0 <= w <= 1 for w in self.weights.values()):
            raise PolicyError("rule weights must be between 0 and 1")

    @classmethod
    def from_toml(cls, path: str | Path) -> Policy:
        try:
            data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
            raise PolicyError(f"cannot read policy {path}: {error}") from error
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Policy:
        """Build a policy, rejecting unknown keys so that a typo cannot weaken it unnoticed."""
        _only(data, "policy", {"thresholds", "sources", "rules", "limits", "quoted", "classifier"})
        thresholds = _table(data, "thresholds", {"flag", "block"})
        sources = _table(data, "sources", {s.value for s in Source})
        rules = _table(data, "rules", {"disabled", "weights"})
        limits = _table(data, "limits", {"max_chars"})
        quoted = _table(data, "quoted", {"soften"})
        classifier = _table(data, "classifier", {"flag", "block", "max_chars"})

        disabled = rules.get("disabled", [])
        weights = rules.get("weights", {})
        soften = quoted.get("soften", True)
        if not isinstance(disabled, list) or not all(isinstance(d, str) for d in disabled):
            raise PolicyError("rules.disabled must be a list of rule names")
        if not isinstance(weights, Mapping):
            raise PolicyError("rules.weights must be a table")
        if not isinstance(soften, bool):
            raise PolicyError("quoted.soften must be true or false")
        return cls(
            flag=_number(thresholds, "flag", 0.4),
            block=_number(thresholds, "block", 0.7),
            sources=MappingProxyType(
                {s: _number(sources, s.value, _DEFAULT_SOURCES[s]) for s in Source}
            ),
            disabled=frozenset(disabled),
            weights={name: _number(weights, name, 0) for name in weights},
            max_chars=_whole(limits, "max_chars", _MAX_CHARS),
            soften_quoted=soften,
            classifier_flag=_number(classifier, "flag", _CLASSIFIER_FLAG),
            classifier_block=_number(classifier, "block", _CLASSIFIER_BLOCK),
            classifier_max_chars=_whole(classifier, "max_chars", _CLASSIFIER_MAX_CHARS),
        )


def _only(table: Mapping[str, Any], name: str, allowed: set[str]) -> None:
    if unknown := set(table) - allowed:
        raise PolicyError(f"unknown key in {name}: {', '.join(sorted(unknown))}")


def _table(data: Mapping[str, Any], name: str, allowed: set[str]) -> Mapping[str, Any]:
    table = data.get(name, {})
    if not isinstance(table, Mapping):
        raise PolicyError(f"{name} must be a table")
    _only(table, name, allowed)
    return table


def _number(table: Mapping[str, Any], key: str, default: float) -> float:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise PolicyError(f"{key} must be a number")
    return float(value)


def _whole(table: Mapping[str, Any], key: str, default: int) -> int:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(f"{key} must be a whole number")
    return value
