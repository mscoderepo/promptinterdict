"""A view is one reading of the input, with a map back to the original offsets."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Piece:
    """``text`` came from ``original[start:end]``; ``exact`` means character for character."""

    text: str
    start: int
    end: int
    exact: bool = True


class View:
    __slots__ = ("_pieces", "_starts", "encoded", "hidden", "name", "text")

    def __init__(
        self, name: str, pieces: Iterable[Piece], *, hidden: bool = False, encoded: bool = False
    ) -> None:
        self.name = name
        self.hidden = hidden
        self.encoded = encoded
        self._pieces = [p for p in pieces if p.text]
        self._starts: list[int] = []
        position = 0
        for piece in self._pieces:
            self._starts.append(position)
            position += len(piece.text)
        self.text = "".join(p.text for p in self._pieces)

    @classmethod
    def of(cls, text: str) -> View:
        return cls("text", [Piece(text, 0, len(text))])

    def span(self, start: int, end: int) -> tuple[int, int]:
        """Map a non-empty range of this view to a range of the original input."""
        first = bisect_right(self._starts, start) - 1
        last = bisect_right(self._starts, max(start, end - 1)) - 1
        head, tail = self._pieces[first], self._pieces[last]
        low = head.start + (start - self._starts[first]) if head.exact else head.start
        high = tail.start + (end - self._starts[last]) if tail.exact else tail.end
        return low, high
