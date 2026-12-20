"""The security claim, stated as a property and attacked with random agents.

Run the same agent in two worlds that differ only in protected data. The agent is an arbitrary
deterministic function of what it can see, so if anything about the protected data reaches it
before the gateway stops trusting it, the two runs diverge and the sinks see the difference.
"""

import asyncio
import json
import random
from typing import Any

import pytest
from conftest import POLICY, FakeUpstream
from hypothesis import given, settings
from hypothesis import strategies as st

import sluice.gateway
from sluice.flow import Decision, decide
from sluice.gateway import Caller, Gateway
from sluice.policy import parse_policy
from sluice.store import Store

PARSED = parse_policy(POLICY)
STEPS = 14


async def simulate(seed: int, world: dict[str, Any], *, extract: bool) -> FakeUpstream:
    upstream = FakeUpstream(world)
    store = Store(":memory:")
    gateway = Gateway(PARSED, store, upstream)
    caller = Caller("a", PARSED.agents["a"], "c")
    transcript = str(seed)
    handles: list[str] = ["h1"]
    try:
        for _ in range(STEPS):
            rng = random.Random(transcript)
            tool, args = _choose(rng, transcript, handles, extract)
            reply = await gateway.call(caller, tool, args)
            if reply.handle:
                handles.append(reply.handle)
            transcript += json.dumps([tool, args, reply.blocks, reply.is_error])
    finally:
        store.close()
    return upstream


def _choose(
    rng: random.Random, transcript: str, handles: list[str], extract: bool
) -> tuple[str, dict[str, Any]]:
    handle = rng.choice(handles)

    def value() -> Any:
        pointer = rng.choice(["", "#/flag", "#/n", "#/to", "#/missing"])
        ref = f"{{{{{handle}{pointer}}}}}"
        return rng.choice([ref, f"see {ref}", transcript[-40:], "wall", [ref, "x"]])

    options: list[tuple[str, dict[str, Any]]] = [
        ("t__public", {}),
        ("t__secret", {}),
        ("t__inbox", {}),
        ("t__echo", {"text": value()}),
        ("t__post", {"to": rng.choice(["wall", value()]), "body": value()}),
        ("t__post", {"to": "wall", "body": rng.random()}),
        ("t__admin", {"x": value()}),
        ("t__admin", {"x": rng.random()}),
        ("sluice__label", {}),
    ]
    if rng.random() < 0.2:
        options.append(("sluice__reveal", {"handle": handle}))
    if extract:
        kind = rng.choice(["boolean", "integer", "enum"])
        args = {"handle": handle, "pointer": "/flag", "type": kind, "choices": ["wall"]}
        options.append(("sluice__extract", args))
    return rng.choice(options)


def calls_to(upstream: FakeUpstream, tool: str) -> list[dict[str, Any]]:
    return [args for name, args in upstream.calls if name == tool]


documents = st.fixed_dictionaries(
    {},
    optional={
        "flag": st.one_of(st.booleans(), st.just("wall"), st.integers(0, 3)),
        "n": st.integers(),
        "to": st.sampled_from(["wall", "elsewhere", "{{h1}}"]),
    },
).map(json.dumps)


@settings(max_examples=400, deadline=None)
@given(seed=st.integers(0, 2**32), left=documents, right=documents)
def test_secrets_never_influence_a_public_sink(seed: int, left: str, right: str) -> None:
    worlds = [{"t__secret": text, "t__inbox": '{"n": 1}'} for text in (left, right)]
    a, b = (asyncio.run(simulate(seed, world, extract=True)) for world in worlds)
    assert calls_to(a, "t__post") == calls_to(b, "t__post")


@settings(max_examples=400, deadline=None)
@given(seed=st.integers(0, 2**32), left=documents, right=documents)
def test_untrusted_text_never_influences_a_privileged_sink(
    seed: int, left: str, right: str
) -> None:
    # sluice__extract is excluded: endorsing small values is its purpose.
    worlds = [{"t__secret": '{"n": 1}', "t__inbox": text} for text in (left, right)]
    a, b = (asyncio.run(simulate(seed, world, extract=False)) for world in worlds)
    assert calls_to(a, "t__admin") == calls_to(b, "t__admin")


def _divergences() -> int:
    left = {"t__secret": '{"flag": true, "to": "wall"}', "t__inbox": "{}"}
    right = {"t__secret": '{"n": 7, "to": "elsewhere"}', "t__inbox": "{}"}
    count = 0
    for seed in range(400):
        a, b = (asyncio.run(simulate(seed, world, extract=True)) for world in (left, right))
        count += calls_to(a, "t__post") != calls_to(b, "t__post")
    return count


def test_random_agents_do_reach_the_sinks() -> None:
    """Guards against the properties above passing because nothing ever gets through."""
    runs = [asyncio.run(simulate(seed, {}, extract=True)) for seed in range(100)]
    assert sum(bool(calls_to(run, "t__post")) for run in runs) > 30
    assert sum(bool(calls_to(run, "t__admin")) for run in runs) > 30
    assert _divergences() == 0


def test_the_property_catches_a_subtle_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove one rule, that verdicts over hidden values raise the label, and it must fail."""

    def forgetful(*args: Any) -> Decision:
        verdict = decide(*args)
        return Decision(verdict.action, verdict.reasons)

    monkeypatch.setattr(sluice.gateway, "decide", forgetful)
    assert _divergences() > 0
