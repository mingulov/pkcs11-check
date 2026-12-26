"""Read a scenario file: XML to elements with line numbers, and nothing else.

The file is untrusted input. A document type declaration is refused, so there are no entities
to expand and nothing to load from elsewhere; size, depth and number of elements have limits.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.parsers import expat

NAMESPACE = "urn:oasis:tc:pkcs11:xmlns"
MAX_FILE = 4 * 1024 * 1024
MAX_DEPTH = 16
MAX_ELEMENTS = 50_000

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


class ScenarioError(ValueError):
    """The file is not a scenario that can be run. Never repeats a value of the file."""

    def __init__(self, message: str, line: int | None = None) -> None:
        self.line = line
        super().__init__(message if line is None else f"line {line}: {message}")


@dataclass
class Element:
    name: str
    line: int
    attributes: dict[str, str]
    children: list[Element] = field(default_factory=list)


@dataclass(frozen=True)
class RawStep:
    """One call: the request and the response that follows it."""

    request: Element
    response: Element


def quoted(name: str) -> str:
    """A name of the file for a message, if it is one: it could be a PIN in the wrong place."""
    return name if _NAME.fullmatch(name) else "(not a name)"


class _Builder:
    def __init__(self, parser: expat.XMLParserType) -> None:
        self._parser = parser
        self._open: list[Element] = []
        self._count = 0
        self.root: Element | None = None

    def _line(self) -> int:
        return self._parser.CurrentLineNumber

    def doctype(self, *_: object) -> None:
        raise ScenarioError("a document type declaration is not allowed", self._line())

    def start(self, tag: str, attributes: dict[str, str]) -> None:
        line = self._line()
        namespace, _, name = tag.rpartition(" ")
        if namespace not in ("", NAMESPACE):
            raise ScenarioError("an element of another XML namespace", line)
        self._count += 1
        if self._count > MAX_ELEMENTS:
            raise ScenarioError(f"more than {MAX_ELEMENTS} elements", line)
        if len(self._open) >= MAX_DEPTH:
            raise ScenarioError(f"elements are nested deeper than {MAX_DEPTH}", line)
        element = Element(name, line, attributes)
        if self._open:
            self._open[-1].children.append(element)
        else:
            self.root = element
        self._open.append(element)

    def end(self, _: str) -> None:
        self._open.pop()


def read_elements(data: bytes) -> Element:
    if len(data) > MAX_FILE:
        raise ScenarioError(f"the file is larger than {MAX_FILE} bytes")
    parser = expat.ParserCreate(namespace_separator=" ")
    builder = _Builder(parser)
    parser.StartDoctypeDeclHandler = builder.doctype
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        raise ScenarioError(
            f"not well-formed XML: {expat.ErrorString(exc.code)}", exc.lineno
        ) from None
    except (LookupError, ValueError) as exc:
        if isinstance(exc, ScenarioError):
            raise
        raise ScenarioError("the encoding of the file is not supported") from None
    assert builder.root is not None  # A document without an element is not well-formed.
    return builder.root


def read_steps(data: bytes) -> list[RawStep]:
    """The calls of a scenario, in order. Text between elements is a comment and is ignored."""
    root = read_elements(data)
    if root.name != "PKCS11":
        raise ScenarioError("the root element is not PKCS11", root.line)
    if root.attributes:
        raise ScenarioError("the root element has attributes", root.line)
    steps = []
    waiting: Element | None = None
    for element in root.children:
        if not element.name.startswith("C_"):
            raise ScenarioError(f"{quoted(element.name)} is not a function", element.line)
        if waiting is None:
            if "rv" in element.attributes:
                raise ScenarioError(
                    f"a response of {quoted(element.name)} without a request", element.line
                )
            waiting = element
            continue
        if element.name != waiting.name or "rv" not in element.attributes:
            raise ScenarioError(
                f"the request of {quoted(waiting.name)} is not followed by its response",
                waiting.line,
            )
        steps.append(RawStep(waiting, element))
        waiting = None
    if waiting is not None:
        raise ScenarioError(f"the request of {quoted(waiting.name)} has no response", waiting.line)
    if not steps:
        raise ScenarioError("the file has no calls", root.line)
    return steps
