"""Hidden values, the ``{{h1}}`` references to them, and bounded extraction."""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Literal

from .labels import Label, join_all

_REF = re.compile(r"\{\{\s*(h\d+)(#[^{}]*)?\s*\}\}")
MAX_HANDLES_PER_CONTEXT = 256
MAX_CHOICES = 64

ExtractType = Literal["boolean", "integer", "number", "date", "enum"]


class UnknownHandle(Exception):
    pass


class UnresolvablePointer(Exception):
    """The pointer does not exist in the hidden value."""


@dataclass(frozen=True, slots=True)
class Resolved:
    value: Any
    label: Label
    missing: bool
    """A pointer did not resolve. Whether one does is a fact about hidden data, so the caller must
    not let the agent notice: not by an error, and not by a label that only moves on failure."""


@dataclass(slots=True)
class Outcome:
    """What an upstream tool returned, including failures: error text is attacker-reachable too."""

    blocks: list[dict[str, Any]]
    structured: Any = None
    is_error: bool = False

    @property
    def text(self) -> str:
        parts = [b["text"] if b.get("type") == "text" else json.dumps(b) for b in self.blocks]
        return "\n".join(parts)

    def at(self, pointer: str) -> Any:
        """RFC 6901 lookup in the structured result, or in the text parsed as JSON."""
        value = self.structured if self.structured is not None else json.loads(self.text)
        if pointer == "":
            return value
        if not pointer.startswith("/"):
            raise KeyError(pointer)
        for raw in pointer[1:].split("/"):
            token = raw.replace("~1", "/").replace("~0", "~")
            if isinstance(value, list):
                if not re.fullmatch(r"0|[1-9]\d{0,8}", token):
                    raise KeyError(token)
                value = value[int(token)]
            elif isinstance(value, dict):
                value = value[token]
            else:
                raise KeyError(token)
        return value


@dataclass(slots=True)
class Hidden:
    tool: str
    label: Label
    outcome: Outcome
    extracts: int = 0

    def lookup(self, pointer: str | None) -> Any:
        if pointer is None:
            return self.outcome.text
        try:
            return self.outcome.at(pointer)
        except (KeyError, IndexError, ValueError, RecursionError):
            raise UnresolvablePointer from None


@dataclass
class HandleVault:
    """In-memory only: hidden values are never written to disk.

    Eviction is by count, never by size, because an agent could otherwise learn the size of
    a hidden value by watching which handles disappear."""

    _by_context: dict[str, OrderedDict[str, Hidden]] = field(default_factory=dict)

    def put(self, context: str, handle: str, hidden: Hidden) -> None:
        held = self._by_context.setdefault(context, OrderedDict())
        held[handle] = hidden
        while len(held) > MAX_HANDLES_PER_CONTEXT:
            held.popitem(last=False)

    def get(self, context: str, handle: str) -> Hidden:
        try:
            return self._by_context[context][handle]
        except KeyError:
            raise UnknownHandle(f"unknown or expired handle {handle!r}") from None

    def resolve(self, context: str, value: Any) -> Resolved:
        """Substitute the references in one argument.

        Substituted text is never re-scanned, so a hidden value containing ``{{h2}}`` cannot pull
        in another one. A pointer that leads nowhere is reported, not raised: see ``missing``."""
        labels: list[Label] = []
        missing = False

        def fetch(match: re.Match[str]) -> Any:
            nonlocal missing
            hidden = self.get(context, match.group(1))
            labels.append(hidden.label)
            pointer = match.group(2)
            try:
                return hidden.lookup(pointer[1:].strip() if pointer else None)
            except UnresolvablePointer:
                missing = True
                return None

        def as_text(match: re.Match[str]) -> str:
            found = fetch(match)
            return found if isinstance(found, str) else json.dumps(found)

        def walk(item: Any) -> Any:
            if isinstance(item, list):
                return [walk(element) for element in item]
            if isinstance(item, dict):
                return {key: walk(element) for key, element in item.items()}
            if not isinstance(item, str):
                return item
            if whole := _REF.fullmatch(item):
                return fetch(whole)  # keeps the original JSON type
            return _REF.sub(as_text, item)

        result = walk(value)
        return Resolved(None if missing else result, join_all(labels), missing)


def coerce_bounded(value: Any, kind: ExtractType, choices: list[str]) -> Any:
    """Return ``value`` only if it fits a type too small to carry instructions, else None."""
    match kind:
        case "boolean":
            return value if isinstance(value, bool) else None
        case "integer" | "number":
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except ValueError:
                    return None
            if isinstance(value, bool) or not isinstance(value, int | float):
                return None
            if kind == "integer" and not isinstance(value, int):
                return None
            return value if abs(value) <= 2**53 else None
        case "date":
            try:
                return date.fromisoformat(value).isoformat() if isinstance(value, str) else None
            except ValueError:
                return None
        case "enum":
            return value if isinstance(value, str) and value in choices else None
