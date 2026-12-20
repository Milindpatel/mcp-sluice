"""Static checks for holes that no single call reveals."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .policy import Policy, Rule


@dataclass(frozen=True, slots=True)
class Finding:
    code: str
    severity: Literal["error", "warning"]
    tool: str
    message: str


def lint(policy: Policy) -> list[Finding]:
    findings = [*_laundering(policy)]
    for name, tool in policy.tools.items():
        rules = tool.effective_rules()
        for index, rule in enumerate(rules):
            tags = _cleared(policy, rule)
            if tool.egress and rule.untrusted == "anything" and tags:
                findings.append(
                    Finding(
                        "S002",
                        "error",
                        name,
                        "exfiltration path: an injected agent may call this egress tool with "
                        f"{'+'.join(sorted(tags))} data. Narrow 'clears' or 'untrusted'.",
                    )
                )
            if not rule.when and index < len(rules) - 1:
                findings.append(
                    Finding(
                        "S003",
                        "warning",
                        name,
                        f"rule {index + 1} has no 'when', so the rules after it are never used",
                    )
                )
        if tool.reveal == "always" and tool.returns.integrity == "untrusted":
            findings.append(
                Finding(
                    "S004",
                    "warning",
                    name,
                    "every call taints the context with untrusted content; 'auto' keeps it usable",
                )
            )
        if not any(agent.allows(name) for agent in policy.agents.values()):
            findings.append(Finding("S005", "warning", name, "no agent can use this tool"))
    return findings


def _cleared(policy: Policy, rule: Rule) -> set[str]:
    return set(policy.tags) if "*" in rule.clears else set(rule.clears)


def _laundering(policy: Policy) -> list[Finding]:
    """What goes into a store must be covered by what its readers declare comes out.

    Otherwise one context can write tainted data and a fresh one can read it back clean. The
    check is static because tracking labels per stored record would itself leak: whether a
    record *became* tainted would depend on data the reader is not supposed to know about."""
    findings = []
    stores = list(policy.stores())
    for store, writer, tool in stores:
        if tool.store is None or tool.store.access != "write":
            continue
        for rule in tool.effective_rules():
            tags = _cleared(policy, rule)
            for other_store, reader, read_tool in stores:
                if other_store != store or read_tool.store is None:
                    continue
                if read_tool.store.access != "read":
                    continue
                declared = read_tool.returns.label()
                lost = sorted(tags - declared.tags)
                if rule.untrusted != "never" and not declared.untrusted:
                    lost.insert(0, "untrusted")
                if lost:
                    findings.append(
                        Finding(
                            "S001",
                            "error",
                            writer,
                            f"laundering path: {store!r} accepts {'+'.join(lost)} data that "
                            f"{reader} returns without that label",
                        )
                    )
    return findings
