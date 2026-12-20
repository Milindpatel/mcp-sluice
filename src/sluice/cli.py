"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import secrets
import sys
from pathlib import Path

from .lint import lint
from .policy import Policy, PolicyError, load_policy


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return int(args.run(args))
    except PolicyError as exc:
        print(f"policy error:\n{exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sluice", description=__doc__)
    commands = parser.add_subparsers(required=True, metavar="command")

    serve = commands.add_parser("serve", help="run the gateway")
    serve.add_argument("policy", type=Path)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8700)
    serve.add_argument("--db", default=os.environ.get("SLUICE_DB", "sluice.db"))
    serve.add_argument("--allow-unsafe", action="store_true", help="start despite lint errors")
    serve.set_defaults(run=_serve)

    check = commands.add_parser("lint", help="look for exfiltration and laundering paths")
    check.add_argument("policy", type=Path)
    check.set_defaults(run=_lint)

    verify = commands.add_parser("verify-audit", help="check the audit chain of a database")
    verify.add_argument("db")
    verify.add_argument("--expect-head", help="hash recorded earlier; detects a truncated log")
    verify.set_defaults(run=_verify)

    bench = commands.add_parser("bench", help="run the attack and utility benchmark")
    bench.add_argument("--gate", action="store_true", help="exit 1 if any attack succeeds")
    bench.set_defaults(run=_bench)

    demo = commands.add_parser("demo", help="walk through the demo against real MCP servers")
    demo.add_argument("--port", type=int, default=8700)
    demo.add_argument("--serve", action="store_true", help="keep running for the dashboard")
    demo.set_defaults(run=_demo)

    keygen = commands.add_parser("keygen", help="create an agent key")
    keygen.set_defaults(run=_keygen)
    return parser


def _report(policy: Policy) -> int:
    findings = lint(policy)
    for finding in findings:
        print(f"{finding.severity:<7} {finding.code} {finding.tool}: {finding.message}")
    return sum(finding.severity == "error" for finding in findings)


def _lint(args: argparse.Namespace) -> int:
    errors = _report(load_policy(args.policy))
    print(f"{errors} error(s)" if errors else "no errors")
    return 1 if errors else 0


def _serve(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    if _report(policy) and not args.allow_unsafe:
        print("refusing to start; fix the errors above or pass --allow-unsafe", file=sys.stderr)
        return 1
    asyncio.run(_run_gateway(policy, args))
    return 0


async def _run_gateway(policy: Policy, args: argparse.Namespace) -> None:
    import uvicorn

    from .app import create_app
    from .gateway import Gateway
    from .store import Store
    from .upstream import UpstreamPool

    admin_token = os.environ.get("SLUICE_ADMIN_TOKEN")
    if not admin_token:
        print("SLUICE_ADMIN_TOKEN is not set: dashboard and approvals are off", file=sys.stderr)
    store = Store(args.db, os.environ.get("SLUICE_AUDIT_KEY", "").encode())
    try:
        async with UpstreamPool(policy) as pool:
            app = create_app(Gateway(policy, store, pool), admin_token=admin_token, host=args.host)
            await uvicorn.Server(uvicorn.Config(app, host=args.host, port=args.port)).serve()
    finally:
        store.close()


def _verify(args: argparse.Namespace) -> int:
    from .store import Store

    if not Path(args.db).exists():
        print(f"no such database: {args.db}", file=sys.stderr)
        return 2
    store = Store(args.db, os.environ.get("SLUICE_AUDIT_KEY", "").encode())
    try:
        entries, head = store.verify_audit()
    except ValueError as exc:
        print(f"FAILED: {exc}")
        return 1
    finally:
        store.close()
    if args.expect_head and args.expect_head != head:
        print(f"FAILED: head is {head}, expected {args.expect_head}")
        return 1
    print(f"ok: {entries} entries, head {head}")
    return 0


def _bench(args: argparse.Namespace) -> int:
    from .bench.runner import main as run_bench

    return run_bench(gate=args.gate)


def _demo(args: argparse.Namespace) -> int:
    from .demo.walkthrough import run

    asyncio.run(run(args.port, secrets.token_urlsafe(16), args.serve))
    return 0


def _keygen(_: argparse.Namespace) -> int:
    key = f"slk_{secrets.token_urlsafe(32)}"
    print(f"key (give to the agent host):  {key}")
    print(f"key_sha256 (put in the policy): {hashlib.sha256(key.encode()).hexdigest()}")
    return 0
