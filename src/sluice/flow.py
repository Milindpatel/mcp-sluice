"""The flow decision: a pure function from labels and a tool's policy to a verdict."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from .labels import BOTTOM, Label, join_all
from .policy import Rule, ToolPolicy


@dataclass(frozen=True, slots=True)
class Decision:
    action: Literal["allow", "approve", "deny"]
    reasons: tuple[str, ...] = ()
    observed: Label = BOTTOM
    """Label of hidden arguments the rules had to look at.

    The agent sees the verdict, so if the verdict depended on a value hidden behind a
    handle, the agent has learned something about it. The gateway joins this label into
    the context before answering."""


def decide(
    tool: ToolPolicy,
    context: Label,
    args: Mapping[str, Any],
    arg_labels: Mapping[str, Label],
) -> Decision:
    observed = BOTTOM
    for rule in tool.effective_rules():
        if rule.when:
            if set(args) - rule.mentioned() or set(rule.when) - set(args):
                continue
            observed = observed.join(join_all(arg_labels[name] for name in rule.when))
            if not all(matcher.matches(args[name]) for name, matcher in rule.when.items()):
                continue
        reasons = _violations(rule, context, arg_labels)
        return Decision(rule.on_violation if reasons else "allow", reasons, observed)
    return Decision("deny", ("no rule accepts these arguments",), observed)


def _violations(rule: Rule, context: Label, arg_labels: Mapping[str, Label]) -> tuple[str, ...]:
    reasons: list[str] = []

    if rule.untrusted != "anything":
        if context.untrusted:
            reasons.append("the context has seen untrusted content, so it cannot choose this call")
        reasons += [
            f"argument {name!r} carries untrusted data"
            for name, label in arg_labels.items()
            if label.untrusted and name not in rule.untrusted_args
        ]

    if "*" not in rule.clears:
        # The context label counts too: merely choosing to call reveals what the agent has seen.
        for source, label in [("the context", context), *_named(arg_labels)]:
            if leaked := label.tags - set(rule.clears):
                reasons.append(f"{source} holds {'+'.join(sorted(leaked))} data")
    return tuple(reasons)


def _named(arg_labels: Mapping[str, Label]) -> list[tuple[str, Label]]:
    return [(f"argument {name!r}", label) for name, label in arg_labels.items()]
