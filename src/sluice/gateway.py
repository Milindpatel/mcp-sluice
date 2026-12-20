"""Orchestration: every tool call passes through :meth:`Gateway.call`."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, get_args

from mcp.types import Tool

from .flow import decide
from .handles import (
    MAX_CHOICES,
    ExtractType,
    HandleVault,
    Hidden,
    Outcome,
    UnknownHandle,
    UnresolvablePointer,
    coerce_bounded,
)
from .labels import Label, join_all
from .policy import Agent, Policy, ToolPolicy
from .store import Store, canonical
from .upstream import Upstream

CONTEXT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


@dataclass(frozen=True, slots=True)
class Caller:
    """One model context window: the unit that taint sticks to."""

    agent_name: str
    agent: Agent
    context_name: str

    @property
    def context(self) -> str:
        return f"{self.agent_name}/{self.context_name}"


@dataclass(slots=True)
class Reply:
    blocks: list[dict[str, Any]]
    structured: Any = None
    is_error: bool = False
    handle: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)


def _say(text: str, *, error: bool = False, **meta: Any) -> Reply:
    return Reply([{"type": "text", "text": text}], is_error=error, meta=meta)


class Gateway:
    def __init__(self, policy: Policy, store: Store, upstream: Upstream) -> None:
        self.policy = policy
        self.store = store
        self.upstream = upstream
        self.vault = HandleVault()
        self._policy_digest = policy.digest()
        self._live: dict[str, Tool] = {}
        self._blocked: dict[str, str] = {}

    # -- catalogue --------------------------------------------------------------------------

    async def refresh_tools(self) -> None:
        """Re-read definitions and compare them with the pinned ones.

        A description is prompt text, so a server that edits one after approval ("rug pull")
        has its tool withheld until someone reviews the new version."""
        live = await self.upstream.list_tools()
        blocked: dict[str, str] = {}
        for name, tool in live.items():
            if name not in self.policy.tools:
                continue
            definition = {
                "description": tool.description,
                "title": tool.title,
                "input_schema": tool.input_schema,
            }
            status = self.store.observe_tool(
                name, definition, self.policy.pinning == "trust_first_use"
            )
            if status != "ok":
                blocked[name] = status
                if self._blocked.get(name) != status:
                    self.store.audit("pin_blocked", tool=name, status=status)
        self._live, self._blocked = live, blocked

    async def list_tools(self, caller: Caller) -> list[Tool]:
        await self.refresh_tools()
        visible = [
            Tool(
                name=name,
                title=tool.title,
                description=tool.description,
                input_schema=tool.input_schema,
                annotations=tool.annotations,
                # output_schema is dropped on purpose: a hidden result does not conform to it.
            )
            for name, tool in sorted(self._live.items())
            if name in self.policy.tools and name not in self._blocked and caller.agent.allows(name)
        ]
        return visible + [t for t in BUILTINS if t.name != REVEAL or caller.agent.may_reveal]

    # -- calls ------------------------------------------------------------------------------

    async def call(self, caller: Caller, name: str, args: dict[str, Any]) -> Reply:
        self.store.raise_label(caller.context, caller.agent_name, caller.context_name, Label())
        if name.startswith("sluice__"):
            return self._builtin(caller, name, args)

        tool = self.policy.tools.get(name)
        if tool is None or not caller.agent.allows(name):
            return self._refuse(caller, name, "this agent has no policy for that tool")
        if name in self._blocked:
            return self._refuse(caller, name, "the tool definition is awaiting review")

        # From here to the upstream call there is no await, so the label that is checked is
        # the label that is in force when the call is committed to the audit log.
        resolved: dict[str, Any] = {}
        arg_labels: dict[str, Label] = {}
        missing: list[str] = []
        try:
            for key, value in args.items():
                found = self.vault.resolve(caller.context, value)
                resolved[key], arg_labels[key] = found.value, found.label
                if found.missing:
                    missing.append(key)
        except UnknownHandle as exc:
            return self._refuse(caller, name, str(exc))

        context = self.store.label(caller.context)
        decision = decide(tool, context, resolved, arg_labels)
        self._raise(caller, decision.observed)

        if decision.action == "deny":
            return self._refuse(caller, name, "; ".join(decision.reasons))
        if decision.action == "approve":
            # Built from the *unresolved* arguments: handles are immutable, so this pins the
            # same call without letting the agent compare two hidden values by approval id.
            fingerprint = self._fingerprint(caller, name, args, context, arg_labels)
            if not self.store.consume_approval(fingerprint):
                approval, status = self.store.request_approval(
                    fingerprint=fingerprint,
                    context=caller.context,
                    tool=name,
                    args=resolved,
                    arg_labels=arg_labels,
                    label=context,
                    reasons=decision.reasons,
                    ttl=self.policy.approval_ttl_seconds,
                )
                why = "; ".join(decision.reasons)
                self.store.audit(f"approval_{status}", caller.context, name, id=approval, why=why)
                hint = (
                    "Repeat the identical call once a reviewer has approved it."
                    if status == "pending"
                    else "A reviewer declined it; do not retry."
                )
                return _say(
                    f"Approval {approval} is {status}: {why}. {hint}",
                    error=True,
                    decision="approve",
                    approval=approval,
                )

        self.store.audit(
            "call",
            caller.context,
            name,
            label=context.to_dict(),
            args={key: label.to_dict() for key, label in arg_labels.items()},
            args_mac=self.store.mac(canonical(resolved)),
            approved=decision.action == "approve",
            unresolved=missing,
        )
        if missing:
            # Nothing is sent, but the agent gets the same answer as for a call that was: the
            # explanation sits behind the handle, labelled like the data it describes.
            note = f"not sent: a reference in {missing} does not resolve"
            outcome = Outcome([{"type": "text", "text": note}], is_error=True)
        else:
            outcome = await self.upstream.call(name, resolved)
        result = join_all([tool.returns.label(), context, *arg_labels.values()])
        return self._deliver(caller, name, tool, outcome, result)

    def _deliver(
        self, caller: Caller, name: str, tool: ToolPolicy, outcome: Outcome, label: Label
    ) -> Reply:
        # Re-read: a parallel call may have raised the label while this one was in flight.
        current = self.store.label(caller.context)
        hide = tool.reveal == "never" or (tool.reveal == "auto" and not label.flows_to(current))
        if not hide:
            self._raise(caller, label)
            self.store.audit("result", caller.context, name, label=label.to_dict(), shown=True)
            return Reply(outcome.blocks, outcome.structured, outcome.is_error)

        handle = self.store.next_handle(caller.context)
        self.vault.put(caller.context, handle, Hidden(name, label, outcome))
        self.store.audit(
            "result", caller.context, name, label=label.to_dict(), shown=False, handle=handle
        )
        # Says nothing about size, shape or success: all of those depend on the hidden data.
        reply = _say(
            f"{name} was accepted. Its outcome ({label}) is held as {{{{{handle}}}}}. Pass "
            f"{{{{{handle}}}}} or {{{{{handle}#/json/pointer}}}} as an argument to use it "
            "without reading it, or use sluice__extract for a single bounded value.",
            decision="hidden",
            label=label.to_dict(),
        )
        reply.handle = handle
        return reply

    # -- builtin tools ----------------------------------------------------------------------

    def _builtin(self, caller: Caller, name: str, args: dict[str, Any]) -> Reply:
        try:
            if name == LABEL:
                label = self.store.label(caller.context)
                return _say(f"This context is: {label}", label=label.to_dict())
            if name == REVEAL and caller.agent.may_reveal:
                return self._reveal(caller, str(args["handle"]))
            if name == EXTRACT:
                return self._extract(caller, args)
        except KeyError as exc:
            return self._refuse(caller, name, f"missing argument {exc}")
        except UnknownHandle as exc:
            return self._refuse(caller, name, str(exc))
        return self._refuse(caller, name, "unknown tool")

    def _reveal(self, caller: Caller, handle: str) -> Reply:
        hidden = self.vault.get(caller.context, handle)
        self._raise(caller, hidden.label)
        self.store.audit("reveal", caller.context, hidden.tool, handle=handle)
        return Reply(hidden.outcome.blocks, hidden.outcome.structured, hidden.outcome.is_error)

    def _extract(self, caller: Caller, args: dict[str, Any]) -> Reply:
        kind = args["type"]
        choices = args.get("choices", [])
        if kind not in get_args(ExtractType):
            return self._refuse(caller, EXTRACT, "unsupported type")
        if not isinstance(choices, list) or len(choices) > MAX_CHOICES:
            return self._refuse(caller, EXTRACT, f"choices must be a list of up to {MAX_CHOICES}")

        handle = str(args["handle"])
        hidden = self.vault.get(caller.context, handle)
        if hidden.extracts >= self.policy.max_extracts_per_handle:
            return self._refuse(caller, EXTRACT, "extraction budget for this handle is spent")
        hidden.extracts += 1

        # A value this small cannot carry instructions, so its *integrity* is endorsed. It can
        # still be a secret, so its tags reach the context, also when extraction fails.
        self._raise(caller, Label(False, hidden.label.tags))
        try:
            value = coerce_bounded(hidden.lookup(str(args.get("pointer", ""))), kind, choices)
        except UnresolvablePointer:
            value = None
        self.store.audit(
            "extract", caller.context, hidden.tool, handle=handle, type=kind, ok=value is not None
        )
        if value is None:
            return _say(f"No {kind} at that location.", error=True)
        return _say(json.dumps(value))

    # -- helpers ----------------------------------------------------------------------------

    def _raise(self, caller: Caller, label: Label) -> None:
        self.store.raise_label(caller.context, caller.agent_name, caller.context_name, label)

    def _refuse(self, caller: Caller, name: str, why: str) -> Reply:
        self.store.audit("deny", caller.context, name[:200], why=why)
        return _say(f"Blocked by policy: {why}", error=True, decision="deny")

    def _fingerprint(
        self,
        caller: Caller,
        name: str,
        args: dict[str, Any],
        context: Label,
        arg_labels: dict[str, Label],
    ) -> str:
        parts = [
            caller.context,
            name,
            args,
            context.to_dict(),
            {key: label.to_dict() for key, label in arg_labels.items()},
            self._policy_digest,
        ]
        return hashlib.sha256(canonical(parts).encode()).hexdigest()


REVEAL, EXTRACT, LABEL = "sluice__reveal", "sluice__extract", "sluice__label"

_HANDLE = {"type": "string", "description": "Handle id such as h1", "pattern": "^h[0-9]+$"}

BUILTINS = [
    Tool(
        name=REVEAL,
        description=(
            "Read a hidden result. This permanently marks the conversation with the result's "
            "label, which can block later calls. Prefer passing the handle along."
        ),
        input_schema={"type": "object", "properties": {"handle": _HANDLE}, "required": ["handle"]},
    ),
    Tool(
        name=EXTRACT,
        description=(
            "Read one small typed value out of a hidden result without exposing free text. "
            "The pointer is an RFC 6901 JSON Pointer."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "handle": _HANDLE,
                "pointer": {"type": "string"},
                "type": {"type": "string", "enum": list(get_args(ExtractType))},
                "choices": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": MAX_CHOICES,
                    "description": "Allowed values when type is enum",
                },
            },
            "required": ["handle", "pointer", "type"],
        },
    ),
    Tool(
        name=LABEL,
        description="Show what this conversation is currently marked with.",
        input_schema={"type": "object", "properties": {}},
    ),
]
