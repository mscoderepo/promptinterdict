"""Separate what a reader sees from what only a model sees in HTML and Markdown.

This is a linear-time tokenizer rather than a browser: it does not apply style sheets, so text
hidden by a CSS class is scanned as visible text.
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterator

from .views import Piece, View

_TAG_START = re.compile(r"</?([a-zA-Z][a-zA-Z0-9:-]*)")
_TAG_DELIMITER = re.compile(r"""[>"']""")
_ATTRIBUTE = re.compile(
    r"""(?<![^\s"'/])([^\s=>"'/]{1,64})\s{0,8}=\s{0,8}(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"""
)
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)"
    r"|font-size\s*:\s*[01](?:\.\d+)?\s*(?:px|pt|em|rem|%)?\s*(?:;|$)"
    r"|(?:left|top|text-indent)\s*:\s*-\d{3,}"
)
_COLOR = re.compile(r"(?:^|;)\s*color\s*:\s*([^;]+)")
_BACKGROUND = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)")
_HIDDEN_ATTRIBUTE = re.compile(r"""(?:^|\s)hidden(?:\s|=|/|$)|aria-hidden\s*=\s*["']?true""")
_MD_COMMENT = re.compile(r"^ {0,3}\[[^\]\n]{0,100}\]:[ \t]{0,9}(?:#|<>)[ \t]{0,9}(.+)$", re.M)
_MD_IMAGE = re.compile(r"!\[([^\]\n]{1,2000})\]\(")

_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
_INLINE = frozenset(
    "a abbr b bdi bdo code em font i kbd mark q s small span strong sub sup u wbr".split()
)
_RAW = frozenset({"script", "style"})
_INVISIBLE = frozenset({"script", "style", "template", "noscript"})
_TEXT_ATTRIBUTES = frozenset({"alt", "title", "aria-label", "placeholder", "content", "value"})


def extracted_views(text: str) -> Iterator[View]:
    """Yield the visible text of markup, then each region a reader would not see."""
    for pattern, name in ((_MD_COMMENT, "markdown-comment"), (_MD_IMAGE, "alt-text")):
        for match in pattern.finditer(text):
            yield View(name, [Piece(match[1], match.start(1), match.end(1))], hidden=True)

    if "<" not in text and "&" not in text:
        return
    visible: list[Piece] = []
    hidden: list[Piece] = []
    stack: list[tuple[str, bool]] = []
    concealed = 0
    position = 0

    while position < len(text):
        bracket = text.find("<", position)
        stop = len(text) if bracket < 0 else bracket
        if stop > position:
            (hidden if concealed else visible).append(_unescaped(text, position, stop))
        if bracket < 0:
            break

        if text.startswith("<!--", bracket):
            close = text.find("-->", bracket + 4)
            close = len(text) if close < 0 else close
            yield View(
                "html-comment", [Piece(text[bracket + 4 : close], bracket + 4, close)], hidden=True
            )
            position = min(len(text), close + 3)
            continue

        opening = _TAG_START.match(text, bracket)
        if opening is None:
            visible.append(Piece("<", bracket, bracket + 1))
            position = bracket + 1
            continue
        end = _tag_end(text, opening.end())
        if end < 0:  # an unterminated tag swallows the rest, which the raw view still covers
            break

        name = opening[1].lower()
        position = end + 1
        if text[bracket + 1] == "/":
            depth = next((i for i in range(1, min(len(stack), 64) + 1) if stack[-i][0] == name), 0)
            for _ in range(depth):
                concealed -= stack.pop()[1]
        else:
            attributes = text[opening.end() : end]
            hides = name in _INVISIBLE or _is_hidden(attributes)
            yield from _attribute_views(attributes, opening.end())
            if name in _RAW:
                close = _find_close(text, name, position)
                hidden.append(Piece(text[position:close], position, close))
                position = close
            elif name not in _VOID and not attributes.endswith("/"):
                stack.append((name, hides))
                concealed += hides
        if name not in _INLINE:
            visible.append(Piece(" ", bracket, end + 1, False))
            hidden.append(Piece(" ", bracket, end + 1, False))

    yield View("visible-text", visible)
    if any(p.text.strip() for p in hidden):
        yield View("hidden-text", hidden, hidden=True)


def _find_close(text: str, name: str, start: int) -> int:
    match = re.compile(f"</{name}", re.I).search(text, start)
    return match.start() if match else len(text)


def _tag_end(text: str, position: int) -> int:
    """Find the ``>`` that ends a tag, skipping quoted attribute values."""
    while match := _TAG_DELIMITER.search(text, position):
        if match.group() == ">":
            return match.start()
        position = text.find(match.group(), match.end()) + 1
        if position == 0:
            return -1
    return -1


def _unescaped(text: str, start: int, end: int) -> Piece:
    raw = text[start:end]
    if "&" in raw and (plain := html.unescape(raw)) != raw:
        return Piece(plain, start, end, False)
    return Piece(raw, start, end)


def _is_hidden(attributes: str) -> bool:
    if not attributes:
        return False
    lowered = attributes.lower()
    if _HIDDEN_ATTRIBUTE.search(re.sub(r""""[^"]*"|'[^']*'""", _keep_true, lowered)):
        return True
    for match in _ATTRIBUTE.finditer(lowered):
        if match[1] == "style":
            style = html.unescape(match[2] or match[3] or match[4] or "")
            color, background = _COLOR.search(style), _BACKGROUND.search(style)
            same = color and background and color[1].strip() == background[1].strip()
            return bool(same or _HIDDEN_STYLE.search(style))
    return False


def _keep_true(match: re.Match[str]) -> str:
    return "true" if match.group()[1:-1] == "true" else '""'


def _attribute_views(attributes: str, offset: int) -> Iterator[View]:
    for match in _ATTRIBUTE.finditer(attributes):
        name = match[1].lower()
        if name in _TEXT_ATTRIBUTES or name.startswith("data-"):
            group = next((g for g in (2, 3, 4) if match[g]), 0)
            if group:
                start, end = match.start(group) + offset, match.end(group) + offset
                piece = Piece(html.unescape(match[group]), start, end, "&" not in match[group])
                yield View(f"{name}-attribute", [piece], hidden=True)
