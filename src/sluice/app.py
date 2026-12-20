"""HTTP surface: the MCP endpoint for agents, and the admin API and dashboard for people."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from importlib.resources import files
from typing import Any

from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError
from mcp.types import (
    INVALID_PARAMS,
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
)
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from . import __version__
from .gateway import CONTEXT_ID, Caller, Gateway
from .policy import Agent, Policy

CONTEXT_HEADER = "sluice-context"

INSTRUCTIONS = (
    "Some tool results are withheld and returned as handles like {{h1}}. Pass a handle as a tool "
    "argument to use the value without reading it. Reading one with sluice__reveal can block "
    "later actions in this conversation."
)


class Auth:
    """Agent keys guard /mcp, the admin token guards /api."""

    def __init__(self, app: ASGIApp, policy: Policy, admin_token: str | None) -> None:
        self._app = app
        self._agents = policy.agents
        self._admin = admin_token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        path = scope["path"]
        authorization = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        scheme, _, token = authorization.partition(" ")
        token = token.strip() if scheme.lower() == "bearer" else ""

        if path.startswith("/mcp"):
            agent = self._agent_for(token)
            if agent is None:
                await _unauthorized()(scope, receive, send)
                return
            scope.setdefault("state", {})["sluice_agent"] = agent
        elif path.startswith("/api") and not self._is_admin(token):
            await _unauthorized()(scope, receive, send)
            return
        await self._app(scope, receive, send)

    def _agent_for(self, token: str) -> tuple[str, Agent] | None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        found = None
        for name, agent in self._agents.items():
            if hmac.compare_digest(agent.key_sha256, digest):
                found = (name, agent)
        return found

    def _is_admin(self, token: str) -> bool:
        return bool(self._admin) and hmac.compare_digest(
            token.encode(), (self._admin or "").encode()
        )


def _unauthorized() -> Response:
    return JSONResponse(
        {"error": "unauthorized"}, status_code=401, headers={"WWW-Authenticate": "Bearer"}
    )


def _caller(request: Request | None) -> Caller:
    assert request is not None
    name, agent = request.scope["state"]["sluice_agent"]
    # MCP 2026-07-28 has no sessions, so the host names the conversation itself. Without the
    # header all of an agent's calls share one context: less convenient, never less safe.
    context = request.headers.get(CONTEXT_HEADER, "default")
    if not CONTEXT_ID.fullmatch(context):
        raise MCPError(INVALID_PARAMS, f"invalid {CONTEXT_HEADER} header")
    return Caller(name, agent, context)


def create_app(
    gateway: Gateway, *, admin_token: str | None = None, host: str = "127.0.0.1"
) -> ASGIApp:
    async def list_tools(ctx: Any, params: PaginatedRequestParams | None) -> ListToolsResult:
        tools = await gateway.list_tools(_caller(ctx.request))
        return ListToolsResult(tools=tools, ttl_ms=0, cache_scope="private")

    async def call_tool(ctx: Any, params: CallToolRequestParams) -> CallToolResult:
        reply = await gateway.call(_caller(ctx.request), params.name, params.arguments or {})
        return CallToolResult.model_validate(
            {
                "content": reply.blocks,
                "structuredContent": reply.structured,
                "isError": reply.is_error,
                "_meta": {f"sluice/{key}": value for key, value in reply.meta.items()} or None,
            }
        )

    server: Server[Any] = Server(
        "mcp-sluice",
        version=__version__,
        instructions=INSTRUCTIONS,
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )
    app: Starlette = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        host=host,
        custom_starlette_routes=_admin_routes(gateway),
    )

    inner = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[Any]:
        async with inner(app) as state:
            await gateway.refresh_tools()
            yield state

    app.router.lifespan_context = lifespan
    return Auth(app, gateway.policy, admin_token)


def _admin_routes(gateway: Gateway) -> list[Route]:
    store = gateway.store
    page = files("sluice").joinpath("static/index.html").read_text(encoding="utf-8")
    # Reviewers look at attacker-controlled strings here, so nothing but our own inline code
    # (pinned by hash) may run and nothing may be fetched from elsewhere.
    csp = "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; "
    csp += f"form-action 'none'; frame-ancestors 'none'; script-src 'sha256-{_script_hash(page)}'"

    async def dashboard(_: Request) -> Response:
        return HTMLResponse(page, headers={"Content-Security-Policy": csp})

    async def health(_: Request) -> Response:
        return JSONResponse({"status": "ok", "version": __version__})

    async def state(_: Request) -> Response:
        return JSONResponse(
            {
                "contexts": store.contexts(),
                "approvals": store.pending_approvals(),
                "pins": store.pins(),
                "audit": store.audit_tail(),
            }
        )

    async def settle(request: Request) -> Response:
        body = await _json_object(request)
        if body is None or not isinstance(body.get("approve"), bool):
            return JSONResponse({"error": "body must be {approve: boolean}"}, status_code=400)
        approval = request.path_params["id"]
        if not store.settle_approval(approval, body["approve"]):
            return JSONResponse({"error": "not pending"}, status_code=409)
        store.audit("approval_settled", id=approval, approved=body["approve"])
        return JSONResponse({"ok": True})

    async def approve_pin(request: Request) -> Response:
        body = await _json_object(request)
        if body is None or not isinstance(body.get("digest"), str):
            return JSONResponse({"error": "body must be {digest: string}"}, status_code=400)
        tool = request.path_params["tool"]
        if not store.approve_pin(tool, body["digest"]):
            return JSONResponse({"error": "the definition has changed again"}, status_code=409)
        store.audit("pin_approved", tool=tool, digest=body["digest"])
        await gateway.refresh_tools()
        return JSONResponse({"ok": True})

    async def verify(_: Request) -> Response:
        try:
            entries, head = store.verify_audit()
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)})
        return JSONResponse({"ok": True, "entries": entries, "head": head})

    def post(path: str, handler: Callable[[Request], Awaitable[Response]]) -> Route:
        return Route(path, handler, methods=["POST"])

    return [
        Route("/", dashboard),
        Route("/healthz", health),
        Route("/api/state", state),
        Route("/api/audit/verify", verify),
        post("/api/approvals/{id}", settle),
        post("/api/pins/{tool}", approve_pin),
    ]


async def _json_object(request: Request) -> dict[str, Any] | None:
    try:
        body = json.loads(await request.body())
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _script_hash(page: str) -> str:
    import base64

    script = page.split("<script>", 1)[1].split("</script>", 1)[0]
    return base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
