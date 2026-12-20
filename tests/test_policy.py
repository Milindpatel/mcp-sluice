import pytest

from sluice.demo.walkthrough import demo_policy
from sluice.lint import lint
from sluice.policy import Matcher, PolicyError, parse_policy


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("ops@acme.example", True),
        ("ops@ACME.example", True),
        (["a@acme.example", "b@acme.example"], True),
        (["a@acme.example", "b@evil.example"], False),
        ([], False),
        ("evil@x.example,ops@acme.example", False),
        ("Ops <evil@x.example>@acme.example", False),
        ("ops@acme.example\n", False),
        ("ops@acme.example.evil.example", False),
        (None, False),
    ],
)
def test_email_domain(value: object, expected: bool) -> None:
    assert Matcher(email_domain=["acme.example"]).matches(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://docs.acme.example/a?b=c", True),
        ("https://DOCS.acme.example:443/", True),
        ("http://docs.acme.example/", False),
        ("https://docs.acme.example@evil.example/", False),
        ("https://evil.example\\@docs.acme.example/", False),
        ("https://docs.acme.example.evil.example/", False),
        ("https://docs.acme.example:8443/", False),
        ("https://docs.acme.example:x/", False),
        ("https://docs.acme.example/ x", False),
    ],
)
def test_url_host(value: str, expected: bool) -> None:
    assert Matcher(url_host=["docs.acme.example"]).matches(value) is expected


def test_numbers_and_choices_do_not_coerce() -> None:
    assert Matcher(max=100).matches(99.5)
    assert not any(Matcher(max=100).matches(v) for v in (101, -1, True, "5", float("nan")))
    assert Matcher(one_of=[1]).matches(1)
    assert not Matcher(one_of=[1]).matches(True)


BASE = """
version: 1
tags: [pii]
servers: {{ s: {{ url: "http://x.test" }} }}
agents: {{ a: {{ key_sha256: "{key}", tools: ["*"] }} }}
tools:
{tools}
"""


def policy_with(tools: str) -> str:
    return BASE.format(key="0" * 64, tools=tools)


@pytest.mark.parametrize(
    ("tools", "message"),
    [
        ("  s__x: { acepts: anything }", "Extra inputs"),
        ("  s__x: {}", "exactly one of"),
        ("  other__x: { accepts: anything }", "undeclared server"),
        ("  s__x: { returns: { tags: [pi] }, accepts: anything }", "undeclared tags"),
        ("  s__x: { rules: [{ when: { to: {} } }] }", "exactly one of"),
        ("  x: { accepts: anything }", "must be named"),
        ("  - [", "YAML"),
    ],
)
def test_mistakes_fail_loudly(tools: str, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        parse_policy(policy_with(tools))


def codes(tools: str) -> set[str]:
    return {finding.code for finding in lint(parse_policy(policy_with(tools)))}


def test_lint_finds_laundering_through_a_store() -> None:
    reader = (
        "  s__r: {{ returns: {{ {label} }}, accepts: anything, "
        "store: {{ name: n, access: read }} }}"
    )
    writer = "  s__w: { store: { name: n, access: write }, accepts: anything }\n"
    assert "S001" in codes(writer + reader.format(label="integrity: trusted, tags: [pii]"))
    assert "S001" in codes(writer + reader.format(label="integrity: untrusted"))
    assert "S001" not in codes(writer + reader.format(label="integrity: untrusted, tags: [pii]"))


def test_lint_finds_exfiltration_and_dead_rules() -> None:
    assert "S002" in codes("  s__x: { egress: true, accepts: anything }")
    assert "S002" not in codes("  s__x: { egress: true, rules: [{ clears: [pii] }] }")
    assert "S003" in codes("  s__x: { rules: [{}, { clears: [pii] }] }")


def test_demo_policy_is_clean() -> None:
    assert lint(demo_policy()) == []
