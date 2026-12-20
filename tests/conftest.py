from collections.abc import Iterator
from typing import Any

import pytest

from sluice.gateway import Caller, Gateway
from sluice.handles import Outcome
from sluice.policy import Policy, parse_policy
from sluice.store import Store

POLICY = """
version: 1
tags: [secret, hr]
servers: { t: { url: "http://unused.test/mcp" } }
agents:
  a: { key_sha256: "KEY_A", tools: ["t__*"] }
  locked: { key_sha256: "KEY_B", tools: ["t__*"], may_reveal: false }
tools:
  t__public: { returns: { integrity: trusted }, accepts: anything }
  t__secret: { returns: { integrity: trusted, tags: [secret] }, accepts: anything }
  t__inbox: { returns: { integrity: untrusted }, accepts: anything }
  t__echo: { returns: { integrity: trusted }, accepts: anything }
  t__post:
    returns: { integrity: trusted }
    rules:
      - when: { to: { one_of: [wall] } }
        untrusted: [body]
  t__admin:
    returns: { integrity: trusted }
    rules: [{ clears: ["*"] }]
  t__pay:
    returns: { integrity: trusted }
    rules: [{ clears: ["*"], on_violation: approve }]
""".replace("KEY_A", "a" * 64).replace("KEY_B", "b" * 64)


class FakeUpstream:
    """Returns canned results and records every call that got through."""

    def __init__(self, results: dict[str, Any] | None = None) -> None:
        self.results = results or {}
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.tools: dict[str, Any] = {}

    async def list_tools(self) -> dict[str, Any]:
        return dict(self.tools)

    async def call(self, tool: str, args: dict[str, Any]) -> Outcome:
        self.calls.append((tool, args))
        result = self.results.get(tool, "done")
        if isinstance(result, Outcome):
            return result
        if tool == "t__echo":
            result = str(args.get("text"))
        return Outcome([{"type": "text", "text": result}])


@pytest.fixture
def policy() -> Policy:
    return parse_policy(POLICY)


@pytest.fixture
def store() -> Iterator[Store]:
    store = Store(":memory:")
    yield store
    store.close()


@pytest.fixture
def upstream() -> FakeUpstream:
    return FakeUpstream(
        {"t__secret": '{"pin": 4821, "who": "Ada"}', "t__inbox": '{"n": 3, "text": "hi"}'}
    )


@pytest.fixture
def gateway(policy: Policy, store: Store, upstream: FakeUpstream) -> Gateway:
    return Gateway(policy, store, upstream)


@pytest.fixture
def caller(policy: Policy) -> Caller:
    return Caller("a", policy.agents["a"], "c1")
