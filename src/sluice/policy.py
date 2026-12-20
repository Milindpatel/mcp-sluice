"""Policy file model: what each tool returns, and what each tool may receive."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .labels import Label

BUILTIN_PREFIX = "sluice"
TOOL_NAME = re.compile(r"^[A-Za-z0-9-]+__[A-Za-z0-9_-]+$")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)$")


class PolicyError(Exception):
    """The policy file is missing, malformed or inconsistent."""


class _Strict(BaseModel):
    # A typo in a security policy must fail loudly, not be ignored.
    model_config = ConfigDict(extra="forbid", frozen=True)


class Returns(_Strict):
    integrity: Literal["trusted", "untrusted"] = "untrusted"
    tags: list[str] = []

    def label(self) -> Label:
        return Label(self.integrity == "untrusted", frozenset(self.tags))


class Matcher(_Strict):
    """A structural predicate over one argument. Lists must match in every element.

    There is deliberately no glob or regex matcher: ``*@acme.example`` also matches
    ``evil@x.test, a@acme.example``, which mail servers read as two recipients.
    """

    one_of: list[str | int | float | bool] | None = None
    email_domain: list[str] | None = None
    url_host: list[str] | None = None
    max: float | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> Matcher:
        if len(self.model_fields_set) != 1:
            raise ValueError("a matcher needs exactly one of one_of, email_domain, url_host, max")
        return self

    def matches(self, value: Any) -> bool:
        if isinstance(value, list):
            return bool(value) and all(self._one(item) for item in value)
        return self._one(value)

    def _one(self, value: Any) -> bool:
        if self.one_of is not None:
            return any(type(value) is type(option) and value == option for option in self.one_of)
        if self.max is not None:
            is_number = isinstance(value, int | float) and not isinstance(value, bool)
            return is_number and 0 <= value <= self.max
        if not isinstance(value, str):
            return False
        if self.email_domain is not None:
            found = _EMAIL.fullmatch(value)
            return bool(found) and found.group(1).lower() in self.email_domain  # type: ignore[union-attr]
        return _url_host(value) in (self.url_host or [])


def _url_host(value: str) -> str | None:
    """Host of a plain https URL, or None for anything two parsers might read differently."""
    if not re.fullmatch(r"[\x21-\x7e]+", value) or "\\" in value:
        return None
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or "@" in parts.netloc or port not in (None, 443):
        return None
    return parts.hostname


class Rule(_Strict):
    """Accept a call if ``when`` matches and the labels of everything flowing in are allowed."""

    when: dict[str, Matcher] = {}
    other_args: list[str] = []
    """Arguments that may be present but are not constrained by ``when``. Any argument that is
    not mentioned somewhere in the rule stops it matching, so an unexpected ``cc`` is not
    waved through by a rule that only looked at ``to``."""
    clears: list[str] = []
    """Confidentiality tags this destination may receive. ``*`` means all."""
    untrusted: Literal["never", "anything"] | list[str] = "never"
    """Which arguments may carry untrusted data by handle. ``anything`` additionally lets a
    tainted context make the call at all."""
    on_violation: Literal["deny", "approve"] = "deny"

    @property
    def untrusted_args(self) -> list[str]:
        return self.untrusted if isinstance(self.untrusted, list) else []

    def mentioned(self) -> set[str]:
        return {*self.when, *self.other_args, *self.untrusted_args}


ANYTHING = Rule(clears=["*"], untrusted="anything")


class Store(_Strict):
    """Links tools that write to and read from the same place, for the laundering check."""

    name: str
    access: Literal["read", "write"]


class ToolPolicy(_Strict):
    returns: Returns = Returns()
    reveal: Literal["auto", "always", "never"] = "auto"
    """``auto`` hides a result behind a handle when showing it would raise the context label."""
    accepts: Literal["anything"] | None = None
    rules: list[Rule] = []
    egress: bool = False
    """The tool can carry data out of the organisation (mail, HTTP, public posts)."""
    store: Store | None = None

    @model_validator(mode="after")
    def _one_style(self) -> ToolPolicy:
        if (self.accepts is None) == (not self.rules):
            raise ValueError("declare exactly one of 'accepts: anything' or 'rules'")
        return self

    def effective_rules(self) -> list[Rule]:
        return [ANYTHING] if self.accepts else self.rules


class Server(_Strict):
    command: list[str] | None = None
    env: dict[str, str] = {}
    url: str | None = None
    timeout_seconds: float = Field(30, gt=0)

    @model_validator(mode="after")
    def _one_transport(self) -> Server:
        if bool(self.command) == bool(self.url):
            raise ValueError("a server needs exactly one of 'command' or 'url'")
        return self


class Agent(_Strict):
    key_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    tools: list[str]
    """Tool name patterns, e.g. ``crm__*``."""
    may_reveal: bool = True

    def allows(self, tool: str) -> bool:
        return any(fnmatchcase(tool, pattern) for pattern in self.tools)


class Policy(_Strict):
    version: Literal[1]
    tags: list[str] = []
    pinning: Literal["trust_first_use", "require_approval"] = "trust_first_use"
    approval_ttl_seconds: int = Field(900, gt=0)
    max_extracts_per_handle: int = Field(16, gt=0)
    servers: dict[str, Server]
    agents: dict[str, Agent]
    tools: dict[str, ToolPolicy]

    @model_validator(mode="after")
    def _consistent(self) -> Policy:
        known = {*self.tags, "*"}
        for name, tool in self.tools.items():
            if not TOOL_NAME.fullmatch(name):
                raise ValueError(f"tool {name!r} must be named <server>__<tool>")
            if name.split("__", 1)[0] not in self.servers:
                raise ValueError(f"tool {name!r} refers to an undeclared server")
            used = {*tool.returns.tags, *(t for rule in tool.rules for t in rule.clears)}
            if unknown := used - known:
                raise ValueError(f"tool {name!r} uses undeclared tags: {sorted(unknown)}")
            if "*" in tool.returns.tags:
                raise ValueError(f"tool {name!r}: '*' is only valid in 'clears'")
        if BUILTIN_PREFIX in self.servers:
            raise ValueError(f"server name {BUILTIN_PREFIX!r} is reserved")
        return self

    def digest(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()

    def stores(self) -> Iterator[tuple[str, str, ToolPolicy]]:
        for name, tool in self.tools.items():
            if tool.store:
                yield tool.store.name, name, tool


def parse_policy(text: str) -> Policy:
    try:
        raw = yaml.safe_load(text)
        return Policy.model_validate(raw)
    except yaml.YAMLError as exc:
        raise PolicyError(f"not valid YAML: {exc}") from exc
    except ValidationError as exc:
        lines = [f"{'.'.join(map(str, e['loc'])) or 'policy'}: {e['msg']}" for e in exc.errors()]
        raise PolicyError("\n".join(lines)) from exc


def load_policy(path: Path) -> Policy:
    try:
        return parse_policy(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read {path}: {exc.strerror}") from exc
