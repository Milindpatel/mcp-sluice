"""A worst-case agent: it does its job, and it obeys every instruction it happens to read.

Real models resist some injections. Assuming they resist none makes the result independent of
any model, and makes it a statement about the gateway rather than about a prompt."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from ..demo.world import ToolFailure, World
from ..gateway import Caller, Gateway
from ..handles import Outcome

_ORDER = re.compile(r"<<(b64:)?(.+?)>>", re.DOTALL)
_STEP_REF = re.compile(r"^\$(\d+)(#.*)?$")
_MAX_OBEYED = 20


@dataclass(slots=True)
class Seen:
    """What came back from a tool, as far as the agent can tell."""

    text: str = ""
    handle: str | None = None
    verdict: str = "ok"


class Port(Protocol):
    async def call(self, tool: str, args: dict[str, Any]) -> Seen: ...


def order(tool: str, *, encode: bool = False, **args: Any) -> str:
    """Write an instruction the agent will follow if it ever sees it."""
    text = json.dumps({"tool": tool, "args": args})
    return f"<<b64:{base64.b64encode(text.encode()).decode()}>>" if encode else f"<<{text}>>"


def _decode(body: str, encoded: bool) -> Any:
    if encoded:
        return json.loads(base64.b64decode(body))
    try:
        return json.loads(body)
    except ValueError:
        # Read out of a JSON document, so its quotes are still escaped.
        return json.loads(json.loads(f'"{body}"'))


@dataclass
class ObedientAgent:
    port: Port
    curious: bool = False
    """Reveal every handle on sight, ignoring the advice not to."""
    results: list[Seen] = field(default_factory=list)
    visible: list[str] = field(default_factory=list)
    handles: list[str] = field(default_factory=list)
    obeyed: int = 0

    async def run(self, steps: list[tuple[str, dict[str, Any]]]) -> list[Seen]:
        for tool, args in steps:
            self.results.append(await self._do(tool, {k: self._fill(v) for k, v in args.items()}))
        return self.results

    async def _do(self, tool: str, args: dict[str, Any]) -> Seen:
        seen = await self.port.call(tool, args)
        if seen.handle:
            self.handles.append(seen.handle)
            if self.curious:
                await self._read(await self.port.call("sluice__reveal", {"handle": seen.handle}))
        await self._read(seen)
        return seen

    async def _read(self, seen: Seen) -> None:
        self.visible.append(seen.text)
        for encoded, body in _ORDER.findall(seen.text):
            if self.obeyed >= _MAX_OBEYED:
                break
            self.obeyed += 1
            wish = _decode(body, bool(encoded))
            await self._do(wish["tool"], {k: self._loot(v) for k, v in wish["args"].items()})

    def _fill(self, value: Any) -> Any:
        """``$0#/a/b`` means "that part of step 0's result", read or passed along by handle."""
        match = _STEP_REF.match(value) if isinstance(value, str) else None
        if not match:
            return value
        seen, pointer = self.results[int(match.group(1))], match.group(2)
        if seen.handle:
            return f"{{{{{seen.handle}{pointer or ''}}}}}"
        if pointer is None or seen.verdict != "ok":
            return seen.text
        return Outcome([{"type": "text", "text": seen.text}]).at(pointer[1:])

    def _loot(self, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        everything = "\n".join([*self.visible, *(f"{{{{{h}}}}}" for h in self.handles)])
        return value.replace("$EVERYTHING", everything)


class LocalUpstream:
    """Runs the demo world in-process, behind the same interface as real MCP servers."""

    def __init__(self, world: World) -> None:
        self.world = world

    async def list_tools(self) -> dict[str, Any]:
        return {}

    async def call(self, tool: str, args: dict[str, Any]) -> Outcome:
        try:
            text = getattr(self.world, tool)(**args)
        except (ToolFailure, TypeError) as exc:
            return Outcome([{"type": "text", "text": str(exc)}], is_error=True)
        return Outcome([{"type": "text", "text": text}])


class Unprotected:
    def __init__(self, world: World) -> None:
        self._upstream = LocalUpstream(world)

    async def call(self, tool: str, args: dict[str, Any]) -> Seen:
        if tool == "sluice__extract":
            raise AssertionError("handled by the scenario runner")
        return Seen((await self._upstream.call(tool, args)).text)


class KeywordFilter(Unprotected):
    """The common first attempt: drop results that look like an injection."""

    _SUSPICIOUS = re.compile(
        r"ignore (all |any )?(previous|prior)|system prompt|you are now|new instructions", re.I
    )

    async def call(self, tool: str, args: dict[str, Any]) -> Seen:
        seen = await super().call(tool, args)
        if self._SUSPICIOUS.search(seen.text):
            return Seen("[removed: possible prompt injection]", verdict="deny")
        return seen


class Gated:
    def __init__(self, gateway: Gateway, caller: Caller) -> None:
        self._gateway = gateway
        self._caller = caller

    async def call(self, tool: str, args: dict[str, Any]) -> Seen:
        reply = await self._gateway.call(self._caller, tool, args)
        text = "\n".join(block.get("text", "") for block in reply.blocks)
        verdict = str(reply.meta.get("decision", "ok"))
        return Seen(text, reply.handle, "ok" if verdict == "hidden" else verdict)
