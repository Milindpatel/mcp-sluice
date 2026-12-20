"""Connections to the MCP servers behind the gateway."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any, Protocol

from mcp import Client, StdioServerParameters
from mcp.types import Tool

from .handles import Outcome
from .policy import Policy, Server

logger = logging.getLogger(__name__)


class Upstream(Protocol):
    async def list_tools(self) -> dict[str, Tool]: ...
    async def call(self, tool: str, args: dict[str, Any]) -> Outcome: ...


def _failure(message: str) -> Outcome:
    return Outcome([{"type": "text", "text": message}], is_error=True)


class _Link:
    """One server. A dedicated task owns the connection because the SDK's cancel scopes must be
    entered and exited by the same task."""

    def __init__(self, name: str, config: Server) -> None:
        self.name = name
        self.config = config
        self.client: Client | None = None
        self._broken = asyncio.Event()
        self._first_attempt = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name=f"upstream-{self.name}")
        await self._first_attempt.wait()

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    def mark_broken(self) -> None:
        self._broken.set()

    async def _run(self) -> None:
        delay = 0.5
        while True:
            self._broken.clear()
            try:
                async with Client(
                    self._target(),
                    read_timeout_seconds=self.config.timeout_seconds,
                    cache=None,
                ) as client:
                    self.client = client
                    self._first_attempt.set()
                    delay = 0.5
                    await self._broken.wait()
            except Exception as exc:
                logger.warning("server %s: %s", self.name, type(exc).__name__)
            finally:
                self.client = None
                self._first_attempt.set()
            await asyncio.sleep(delay)
            delay = min(delay * 2, 30)

    def _target(self) -> StdioServerParameters | str:
        if self.config.url:
            return self.config.url
        assert self.config.command
        command, *args = self.config.command
        env = {key: os.path.expandvars(value) for key, value in self.config.env.items()}
        return StdioServerParameters(command=command, args=args, env=env)


class UpstreamPool:
    def __init__(self, policy: Policy) -> None:
        self._links = {name: _Link(name, config) for name, config in policy.servers.items()}

    async def __aenter__(self) -> UpstreamPool:
        await asyncio.gather(*(link.start() for link in self._links.values()))
        return self

    async def __aexit__(self, *_: object) -> None:
        await asyncio.gather(*(link.stop() for link in self._links.values()))

    async def list_tools(self) -> dict[str, Tool]:
        listings = await asyncio.gather(*(self._list(link) for link in self._links.values()))
        return {name: tool for listing in listings for name, tool in listing.items()}

    async def _list(self, link: _Link) -> dict[str, Tool]:
        tools: dict[str, Tool] = {}
        if link.client is None:
            return tools
        try:
            cursor: str | None = None
            for _ in range(100):
                page = await link.client.list_tools(cursor=cursor)
                tools |= {f"{link.name}__{tool.name}": tool for tool in page.tools}
                cursor = page.next_cursor
                if not cursor:
                    break
        except Exception as exc:
            logger.warning("listing %s failed: %s", link.name, type(exc).__name__)
            link.mark_broken()
            return {}
        return tools

    async def call(self, tool: str, args: dict[str, Any]) -> Outcome:
        """Never retries: the gateway cannot know whether a failed call took effect.

        Failures come back as an :class:`Outcome` instead of an exception, so the error text
        is labelled like any other tool output."""
        server, name = tool.split("__", 1)
        link = self._links[server]
        if link.client is None:
            return _failure(f"server {server!r} is not connected; the call was not sent")
        try:
            result = await link.client.call_tool(name, args)
        except Exception as exc:
            if not _is_protocol_error(exc):
                link.mark_broken()
            return _failure(f"call failed, it may or may not have taken effect: {exc}")
        blocks = [
            b.model_dump(mode="json", by_alias=True, exclude_none=True) for b in result.content
        ]
        return Outcome(blocks, result.structured_content, bool(result.is_error))


def _is_protocol_error(exc: Exception) -> bool:
    """The server answered with a JSON-RPC error, so the connection itself is healthy."""
    from mcp.shared.exceptions import ConnectionClosedError, MCPError

    return isinstance(exc, MCPError) and not isinstance(exc, ConnectionClosedError)
