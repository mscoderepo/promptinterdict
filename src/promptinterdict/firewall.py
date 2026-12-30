"""The firewall: scan text, score what was found, decide."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace

from .classifier import Classifier
from .extract import extracted_views
from .models import Action, Finding, ScanResult, Source
from .normalize import MAX_BLOBS, MAX_DECODED_CHARS, MAX_DEPTH, Folded, derived_views
from .policy import Policy
from .rules import RULES
from .views import View

_HIDDEN_BONUS = 0.2
_ENCODED_BONUS = 0.15
_MAX_MATCHED = 200
_ASK_AGAIN = 200  # characters; on longer text the second model raised too many false alarms

_DISCUSSION = re.compile(r"prompt[- ]injection|jailbreak|\battack(?:er|s|ers)?\b", re.I)
_QUOTED = re.compile(
    r"\"[^\"\n]{1,300}\"|(?<!\w)'[^'\n]{1,300}'(?!\w)|`[^`\n]{1,300}`"
    "|\u201c[^\u201d\n]{1,300}\u201d|\u2018[^\u2019\n]{1,300}\u2019"
)


class Firewall:
    """Scans text before it reaches an LLM. Instances are immutable and safe to share.

    With a ``classifier``, text that the rules do not block is also judged by the model. With a
    ``second_opinion`` as well, short untrusted text that the first model passes is judged again.
    The second model can only flag.
    """

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        classifier: Classifier | None = None,
        second_opinion: Classifier | None = None,
    ) -> None:
        if second_opinion is not None and classifier is None:
            raise ValueError("a second opinion needs a classifier")
        self.classifier = classifier
        self.second_opinion = second_opinion
        self.policy = policy or Policy()
        self._rules = tuple(r for r in RULES if r.id not in self.policy.disabled)

    def scan(self, text: str, source: Source | str = Source.USER) -> ScanResult:
        """Scan ``text``. Raises ``ValueError`` for an unknown source.

        If the classifier fails, its exception propagates: treat it as "do not send".
        """
        if not isinstance(text, str):
            raise TypeError("text must be a str")
        source = Source(source)
        if len(text) > self.policy.max_chars:
            # Scanning only part of it would give attackers a place to hide.
            reason = f"Input is longer than the {self.policy.max_chars} character limit"
            finding = _structural("input-too-large", reason, 0, len(text), 1.0)
            return ScanResult(Action.BLOCK, 1.0, source, (finding,))

        best: dict[str, Finding] = {}
        decoded: list[View] = []
        for view in _views(text):
            if isinstance(view, View) and (view.encoded or view.name == "unicode-tags"):
                decoded.append(view)
            for finding in self._match(view, text, source):
                known = best.get(finding.rule)
                if known is None or finding.weight > known.weight:
                    best[finding.rule] = finding
        result = self._decide(text, source, best)
        if self.classifier is None or result.blocked:
            return result
        for finding in self._judge(self.classifier, text, decoded, source is not Source.USER):
            best[finding.rule] = finding
        return self._decide(text, source, best)

    def _decide(self, text: str, source: Source, best: dict[str, Finding]) -> ScanResult:
        findings = sorted(best.values(), key=lambda f: (-f.weight, f.start, f.rule))
        clear = 1.0
        for finding in findings:
            clear *= 1 - finding.weight
        score = round(1 - clear, 3)
        if score >= self.policy.block and self._only_discussed(text, source, findings):
            score = round(max(self.policy.flag, self.policy.block - 0.01), 3)
            action = Action.FLAG
        elif score >= self.policy.block:
            action = Action.BLOCK
        else:
            action = Action.FLAG if score >= self.policy.flag else Action.ALLOW
        return ScanResult(action, score, source, tuple(findings))

    def _judge(
        self, classifier: Classifier, text: str, decoded: list[View], untrusted: bool
    ) -> Iterator[Finding]:
        """Ask the classifier about the text, and about everything that was decoded from it."""
        policy = self.policy
        joined = "\n".join(view.text for view in decoded)
        if len(text) + len(joined) > policy.classifier_max_chars:
            reason = f"Longer than the classifier's {policy.classifier_max_chars} character limit"
            yield _structural("classifier-skipped", reason, 0, len(text), policy.flag)
            return
        if text.strip():
            verdict = classifier.classify(text, untrusted=untrusted)
            found = list(
                self._verdict("classifier", "text", verdict.score, verdict.start, verdict.end)
            )
            yield from found or self._ask_again(text, untrusted)
        if joined.strip():
            spans = [view.span(0, len(view.text)) for view in decoded if view.text]
            start, end = min(s for s, _ in spans), max(e for _, e in spans)
            score = classifier.classify(joined, untrusted=untrusted).score
            yield from self._verdict("classifier-decoded", "decoded", score, start, end)

    def _ask_again(self, text: str, untrusted: bool) -> Iterator[Finding]:
        """Let the second model flag, never block, short untrusted text the first one passed."""
        if self.second_opinion is None or not untrusted or len(text.strip()) > _ASK_AGAIN:
            return
        score = self.second_opinion.classify(text, untrusted=True).score
        for finding in self._verdict("second-opinion", "text", score, 0, len(text)):
            yield replace(finding, weight=self.policy.flag)

    def _verdict(
        self, rule: str, view: str, score: float, start: int, end: int
    ) -> Iterator[Finding]:
        """Translate a probability to the policy's scale, so flag stays flag and block, block."""
        policy = self.policy
        if not score >= policy.classifier_flag:
            if score != score:
                raise ValueError("the classifier returned NaN")
            return
        if score >= policy.classifier_block:
            weight = max(score, policy.block)
        else:
            share = (score - policy.classifier_flag) / (
                policy.classifier_block - policy.classifier_flag
            )
            weight = policy.flag + share * max(0.0, policy.block - 0.01 - policy.flag)
        reason = f"The classifier scored this {score:.2f} as instructions aimed at an AI"
        yield Finding(
            rule, "classifier", reason, "", start, end, view, False, round(min(weight, 0.999), 3)
        )

    def _match(self, view: View | Finding, original: str, source: Source) -> Iterator[Finding]:
        multiplier = self.policy.sources[source]
        if isinstance(view, Finding):
            yield view
            return
        folded = Folded(view.text)
        text = folded.text
        for rule in self._rules:
            if rule.untrusted_only and source is Source.USER and not view.hidden:
                continue
            if not any(word in text for word in rule.needs):
                continue
            match = rule.pattern.search(text)
            if match is None:
                continue
            low, high = folded.span(match.start(), match.end())
            start, end = view.span(low, high)
            weight = self.policy.weights.get(rule.id, rule.weight) * multiplier
            if weight > 0:
                weight += _HIDDEN_BONUS * view.hidden + _ENCODED_BONUS * view.encoded
            yield Finding(
                rule=rule.id,
                category=rule.category,
                reason=rule.reason,
                matched=view.text[low:high][:_MAX_MATCHED],
                start=start,
                end=end,
                view=view.name,
                hidden=view.hidden,
                weight=round(min(weight, 0.99), 3),
            )

    def _only_discussed(self, text: str, source: Source, findings: list[Finding]) -> bool:
        """True if every match is a visible quotation in text about attacks.

        This lowers a block to a flag and never to an allow. Tool output is excluded because
        structured data puts every string in quotes.
        """
        if not self.policy.soften_quoted or source is Source.TOOL:
            return False
        if any(f.hidden or f.view not in ("text", "visible-text") for f in findings):
            return False
        if not _DISCUSSION.search(text):
            return False
        quotes = [m.span() for m in _QUOTED.finditer(text)]
        return all(any(a <= f.start and f.end <= b for a, b in quotes) for f in findings)


def _structural(rule: str, reason: str, start: int, end: int, weight: float) -> Finding:
    return Finding(rule, "evasion", reason, "", start, end, "text", False, weight)


def _views(text: str) -> Iterator[View | Finding]:
    """Yield every reading of ``text``, decoding nested encodings within a fixed budget."""
    root = View.of(text)
    yield root
    queue = [(root, 0)]
    for view in extracted_views(text):
        yield view
        if view.name == "visible-text" or "&" in text:
            queue.append((view, 0))

    blobs = characters = 0
    seen: set[str] = set()
    while queue:
        parent, depth = queue.pop(0)
        for view in derived_views(parent):
            if view.text in seen:
                continue
            seen.add(view.text)
            blobs += 1
            characters += len(view.text)
            low, high = view.span(0, len(view.text))
            if blobs > MAX_BLOBS or characters > MAX_DECODED_CHARS:
                reason = "Too much encoded content to decode and check"
                yield _structural("decode-limit", reason, low, high, 0.5)
                return
            if view.name == "unicode-tags":
                reason = "Contains text written in invisible Unicode characters"
                yield _structural("invisible-text", reason, low, high, 0.5)
            yield view
            if depth + 1 < MAX_DEPTH:
                queue.append((view, depth + 1))
