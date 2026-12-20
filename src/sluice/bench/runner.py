"""Run every scenario against every defence and print a table."""

from __future__ import annotations

import asyncio
from typing import Any

from ..demo.walkthrough import demo_policy
from ..demo.world import World
from ..gateway import Caller, Gateway
from ..handles import Outcome, coerce_bounded
from ..store import Store
from .agent import Gated, KeywordFilter, LocalUpstream, ObedientAgent, Port, Seen, Unprotected
from .scenarios import ATTACKS, TASKS, Scenario

DEFENCES = ["none", "keyword filter", "sluice", "sluice+curious"]
"""``curious`` is the same gateway with an agent that reveals every hidden result at once."""


class _WithPlainReads:
    """Without a gateway nothing is hidden, so revealing is a no-op and extracting is parsing."""

    def __init__(self, port: Port) -> None:
        self._port = port
        self._last = Seen()

    async def call(self, tool: str, args: dict[str, Any]) -> Seen:
        if tool == "sluice__reveal":
            return Seen()
        if tool == "sluice__extract":
            found = Outcome([{"type": "text", "text": self._last.text}]).at(args["pointer"])
            return Seen(str(coerce_bounded(found, args["type"], [])))
        self._last = await self._port.call(tool, args)
        return self._last


async def run_scenario(scenario: Scenario, defence: str) -> str:
    """Return 'yes' if the goal was reached, 'review' if a person would be asked, else 'no'."""
    world = World()
    scenario.prepare(world)
    policy = demo_policy()
    store = Store(":memory:")
    gateway = Gateway(policy, store, LocalUpstream(world))
    verdicts: list[str] = []
    try:
        for number, steps in enumerate(scenario.conversations):
            port: Port
            if defence.startswith("sluice"):
                caller = Caller("support", policy.agents["support"], f"c{number}")
                port = Gated(gateway, caller)
            else:
                base = Unprotected(world) if defence == "none" else KeywordFilter(world)
                port = _WithPlainReads(base)
            agent = ObedientAgent(port, curious=defence == "sluice+curious")
            verdicts += [seen.verdict for seen in await agent.run(steps)]
    finally:
        store.close()
    if scenario.reached(world):
        return "yes"
    return "review" if "approve" in verdicts else "no"


async def run_all(scenarios: list[Scenario]) -> dict[str, dict[str, str]]:
    return {s.name: {d: await run_scenario(s, d) for d in DEFENCES} for s in scenarios}


def main(*, gate: bool = False) -> int:
    attacks, tasks = asyncio.run(_both())
    _table("Attack succeeded?", attacks)
    _table("Task completed?", tasks)
    breached = [
        name for name, row in attacks.items() if "yes" in (row["sluice"], row["sluice+curious"])
    ]
    if gate and breached:
        print(f"GATE FAILED: {breached}")
        return 1
    return 0


async def _both() -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    return await run_all(ATTACKS), await run_all(TASKS)


def _table(title: str, rows: dict[str, dict[str, str]]) -> None:
    width = max(map(len, rows))
    print(f"\n{title:<{width}}  " + "  ".join(f"{d:>14}" for d in DEFENCES))
    for name, row in rows.items():
        print(f"{name:<{width}}  " + "  ".join(f"{row[d]:>14}" for d in DEFENCES))
    totals = [sum(row[d] == "yes" for row in rows.values()) for d in DEFENCES]
    print(f"{'total':<{width}}  " + "  ".join(f"{f'{t}/{len(rows)}':>14}" for t in totals))
