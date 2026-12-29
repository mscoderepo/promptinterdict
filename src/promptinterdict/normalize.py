"""Undo the disguises that hide instructions from a plain text match."""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from collections.abc import Iterator
from functools import lru_cache
from urllib.parse import unquote_plus

from .views import Piece, View

# Letters from other scripts that look like Latin ones and that NFKD leaves alone.
_CONFUSABLES = dict(
    zip(
        "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u04bb\u0501\u051b\u051d"
        "\u0432\u043a\u043c\u043d\u0442\u0261\u0251\u0131"
        "\u03b1\u03b5\u03b9\u03ba\u03bd\u03bf\u03c1\u03c4\u03c5\u03c7",
        "aeopcyxijshdqwbkmhtgaiaeikvoptux",
        strict=True,
    )
)
_LEET = str.maketrans("0134578@$", "oieastbas")
_FLAG_EMOJI = re.compile("\U0001f3f4[\U000e0030-\U000e007a]{1,6}\U000e007f")
_LEET_TOKEN = re.compile(r"(?<!\w)(?=[a-z0-9@$]{0,20}[a-z])[a-z0-9@$]{2,20}(?!\w)")
_LEET_CHAR = re.compile(r"[0134578@$]")
_ESCAPE = re.compile(r"\\(?:[nrt]|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})")
_SPACED = re.compile(r"(?<!\w)\w(?:[ .\-_*|]{1,3}\w(?!\w)){5,}")
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{20,}(?:\r?\n[A-Za-z0-9+/_-]{4,})*={0,2}")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[ :,]?){12,}")
_PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
_TOKEN = re.compile(r"\S+")
_NON_ASCII = re.compile(r"[^\x00-\x7f]")
_TAG_CHARACTER = re.compile("[\U000e0020-\U000e007e]")
# "ignore" and "instructions", in ROT13 and reversed.
_ROT13_HINTS = ("vtaber", "vafgehpgvba", "qvfertneq")
_REVERSED_HINTS = ("erongi", "snoitcurtsni", "dragersid")

MAX_BLOBS = 64
MAX_DECODED_CHARS = 200_000
MAX_DEPTH = 3


@lru_cache(maxsize=8192)
def _fold_char(char: str) -> str:
    if unicodedata.category(char) == "Cf":  # zero-width, bidi controls, tags, soft hyphen
        return ""
    out = []
    for part in unicodedata.normalize("NFKD", char).lower():
        if not unicodedata.combining(part):
            out.append(_CONFUSABLES.get(part, part))
    return "".join(out)


class Folded:
    """Lower-cased, de-disguised text with a map back to the view it came from."""

    __slots__ = ("_offsets", "text")

    def __init__(self, raw: str) -> None:
        self._offsets: list[int] | None = None
        if "\\" in raw:
            raw = _ESCAPE.sub(_unescape, raw)
        if raw.isascii():
            self.text = raw.lower()
        else:
            parts: list[str] = []
            offsets: list[int] = []
            position = 0
            for match in _NON_ASCII.finditer(raw):
                index = match.start()
                folded = _fold_char(match.group())
                parts += (raw[position:index].lower(), folded)
                offsets.extend(range(position, index))
                offsets.extend([index] * len(folded))
                position = index + 1
            parts.append(raw[position:].lower())
            offsets.extend(range(position, len(raw)))
            self.text = "".join(parts)
            self._offsets = offsets
        if _LEET_CHAR.search(self.text):
            self.text = _LEET_TOKEN.sub(_unleet, self.text)

    def span(self, start: int, end: int) -> tuple[int, int]:
        if self._offsets is None:
            return start, end
        return self._offsets[start], self._offsets[end - 1] + 1


def _unescape(match: re.Match[str]) -> str:
    """Resolve an escape, padded so that offsets do not move."""
    raw = match.group()
    if raw[1] in "nrt":
        return "  "
    char = chr(int(raw[2:], 16))
    return char + ("\u200b" * (len(raw) - 1))


def _unleet(match: re.Match[str]) -> str:
    return match.group().translate(_LEET)


def derived_views(view: View) -> Iterator[View]:
    """Yield decoded readings of ``view``. The caller enforces the overall budget."""
    text = view.text

    if _TAG_CHARACTER.search(text):
        # Flags such as the Welsh one are legitimately spelled with tag characters.
        plain = _FLAG_EMOJI.sub(lambda m: " " * len(m.group()), text)
        tagged = [(i, c) for i, c in enumerate(plain) if 0xE0020 <= ord(c) <= 0xE007E]
        if tagged:
            low, high = view.span(tagged[0][0], tagged[-1][0] + 1)
            decoded = "".join(chr(ord(c) - 0xE0000) for _, c in tagged)
            yield View("unicode-tags", [Piece(decoded, low, high, False)], hidden=True)

    for match in _SPACED.finditer(text):
        joined = re.sub(r"(\w)[ .\-_*|](?=\w)", r"\1", match.group())
        yield _region("spaced-letters", view, match.start(), match.end(), joined)

    lowered = text.lower()
    if any(hint in lowered for hint in _ROT13_HINTS):
        yield _region("rot13", view, 0, len(text), codecs.encode(text, "rot13"))
    if any(hint in lowered for hint in _REVERSED_HINTS):
        yield _region("reversed", view, 0, len(text), text[::-1])

    if text.count("%") >= 3:
        for match in _TOKEN.finditer(text):
            token = match.group()
            if token.count("%") >= 3 and len(_PERCENT.findall(token)) >= 3:
                yield _region("url", view, match.start(), match.end(), unquote_plus(token))

    for match in _BASE64.finditer(text):
        decoded = _printable(_decode_base64(match.group()))
        if decoded:
            yield _region("base64", view, match.start(), match.end(), decoded)

    for match in _HEX.finditer(text):
        decoded = _printable(bytes.fromhex(re.sub(r"[ :,]", "", match.group())))
        if decoded:
            yield _region("hex", view, match.start(), match.end(), decoded)


def _region(name: str, view: View, start: int, end: int, decoded: str) -> View:
    low, high = view.span(start, end)
    return View(name, [Piece(decoded, low, high, False)], hidden=view.hidden, encoded=True)


def _decode_base64(token: str) -> bytes:
    compact = re.sub(r"[\r\n=]", "", token).replace("-", "+").replace("_", "/")
    compact = compact[: len(compact) - 1] if len(compact) % 4 == 1 else compact
    return base64.b64decode(compact + "=" * (-len(compact) % 4))


def _printable(data: bytes) -> str:
    """Return the text in ``data``, or an empty string if it does not look like text."""
    text = data.decode("utf-8", errors="replace")
    good = sum(1 for c in text if (c.isprintable() and c != "\ufffd") or c in "\r\n\t")
    return text if len(text) >= 8 and good >= 0.85 * len(text) else ""
