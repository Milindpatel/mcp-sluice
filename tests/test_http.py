"""End to end: SDK client -> HTTP gateway -> stdio MCP servers in real subprocesses."""

import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from sluice.app import create_app
from sluice.demo.walkthrough import DEMO_KEY, demo_policy
from sluice.gateway import Gateway
from sluice.store import Store
from sluice.upstream import UpstreamPool

ADMIN = {"Authorization": "Bearer admin"}


@asynccontextmanager
async def running() -> AsyncIterator[str]:
    policy = demo_policy()
    store = Store(":memory:")
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    async with UpstreamPool(policy) as pool:
        app = create_app(Gateway(policy, store, pool), admin_token="admin")
        server = uvicorn.Server(uvicorn.Config(app, port=port, log_level="warning"))
        task = asyncio.create_task(server.serve())
        while not server.started:  # noqa: ASYNC110
            await asyncio.sleep(0.02)
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            await task
    store.close()


@asynccontextmanager
async def agent(base: str, context: str | None, mode: Any = "auto") -> AsyncIterator[Client]:
    headers = {"Authorization": f"Bearer {DEMO_KEY}"}
    if context:
        headers["Sluice-Context"] = context
    async with httpx2.AsyncClient(headers=headers, timeout=20) as http:
        transport = streamable_http_client(f"{base}/mcp", http_client=http)
        async with Client(transport, mode=mode, cache=None) as client:
            yield client


def text(result: Any) -> str:
    return result.content[0].text


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_taint_follows_the_context_header(mode: str) -> None:
    async with running() as base:
        async with agent(base, "one", mode) as client:
            names = {tool.name for tool in (await client.list_tools()).tools}
            assert {"mail__send", "crm__refund", "sluice__extract"} <= names
            assert "{{h1}}" in text(await client.call_tool("mail__read_inbox"))
            revealed = await client.call_tool("sluice__reveal", {"handle": "h1"})
            assert "order A-17" in text(revealed)

        refund = {"customer_id": "C-9", "amount": 30}
        # A new connection does not launder the context, a different conversation is unaffected.
        async with agent(base, "one", mode) as client:
            assert (await client.call_tool("crm__refund", refund)).is_error
        async with agent(base, "two", mode) as client:
            assert not (await client.call_tool("crm__refund", refund)).is_error


async def test_calls_without_a_context_header_share_one() -> None:
    async with running() as base:
        async with agent(base, None) as client:
            await client.call_tool("mail__read_inbox")
            await client.call_tool("sluice__reveal", {"handle": "h1"})
        async with agent(base, None) as client:
            assert "untrusted" in text(await client.call_tool("sluice__label"))


async def test_review_over_the_admin_api() -> None:
    async with running() as base, httpx2.AsyncClient(base_url=base, timeout=20) as http:
        refund = {"customer_id": "C-9", "amount": 250}
        async with agent(base, "big") as client:
            # Over the limit of 100 no rule matches at all; under it, taint asks for review.
            assert "no rule" in text(await client.call_tool("crm__refund", refund))
            await client.call_tool("mail__read_inbox")
            await client.call_tool("sluice__reveal", {"handle": "h1"})
            refund["amount"] = 50
            assert "pending" in text(await client.call_tool("crm__refund", refund))

            state = (await http.get("/api/state", headers=ADMIN)).json()
            [pending] = state["approvals"]
            assert pending["args"] == refund
            url = f"/api/approvals/{pending['id']}"
            assert (await http.post(url, json={"approve": "yes"}, headers=ADMIN)).status_code == 400
            assert (await http.post(url, json={"approve": True}, headers=ADMIN)).status_code == 200
            assert (await http.post(url, json={"approve": True}, headers=ADMIN)).status_code == 409
            assert not (await client.call_tool("crm__refund", refund)).is_error

        verdict = (await http.get("/api/audit/verify", headers=ADMIN)).json()
        assert verdict["ok"] and verdict["entries"] > 5


async def test_authentication() -> None:
    async with running() as base, httpx2.AsyncClient(base_url=base, timeout=20) as http:
        wrong = {"Authorization": "Bearer nope"}
        agent_key = {"Authorization": f"Bearer {DEMO_KEY}"}
        assert (await http.post("/mcp", json={}, headers=wrong)).status_code == 401
        assert (await http.post("/mcp", json={})).status_code == 401
        assert (await http.get("/api/state", headers=agent_key)).status_code == 401
        assert (await http.get("/healthz")).status_code == 200
        page = await http.get("/")
        assert "script-src 'sha256-" in page.headers["content-security-policy"]
