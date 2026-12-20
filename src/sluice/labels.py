"""The security lattice.

A label answers two questions about a piece of data:

* could someone outside the trust boundary have influenced it? (``untrusted``)
* which kinds of sensitive information might it reveal? (``tags``)

Labels only ever combine with :meth:`Label.join`, which moves *up* the lattice, so
mixing data can add restrictions but never silently drop them.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Label:
    untrusted: bool = False
    tags: frozenset[str] = frozenset()

    def join(self, other: Label) -> Label:
        return Label(self.untrusted or other.untrusted, self.tags | other.tags)

    def flows_to(self, other: Label) -> bool:
        """True when data with this label may enter a context already labelled ``other``
        without raising it."""
        return self.untrusted <= other.untrusted and self.tags <= other.tags

    def to_dict(self) -> dict[str, Any]:
        return {"untrusted": self.untrusted, "tags": sorted(self.tags)}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Label:
        return cls(bool(raw["untrusted"]), frozenset(raw["tags"]))

    def __str__(self) -> str:
        integrity = "untrusted" if self.untrusted else "trusted"
        return f"{integrity}, {'+'.join(sorted(self.tags)) or 'public'}"


BOTTOM = Label()


def join_all(labels: Iterable[Label]) -> Label:
    result = BOTTOM
    for label in labels:
        result = result.join(label)
    return result
