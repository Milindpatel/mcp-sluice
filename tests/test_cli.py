import asyncio
from pathlib import Path

import pytest

from sluice.bench.runner import run_all
from sluice.bench.scenarios import ATTACKS, TASKS
from sluice.cli import main
from sluice.store import Store


def test_benchmark_results() -> None:
    attacks = asyncio.run(run_all(ATTACKS))
    assert all(row["none"] == "yes" for row in attacks.values()), "every attack must be real"
    assert all(row["sluice"] != "yes" for row in attacks.values())
    assert all(row["sluice+curious"] != "yes" for row in attacks.values())
    tasks = asyncio.run(run_all(TASKS))
    assert all(row["none"] == "yes" for row in tasks.values())
    assert [row["sluice"] for row in tasks.values()] == ["yes"] * 5 + ["review"] * 2


def test_lint_and_serve_refuse_an_unsafe_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(
        "version: 1\ntags: [pii]\nservers: { s: { url: 'http://x.test' } }\n"
        f"agents: {{ a: {{ key_sha256: '{'0' * 64}', tools: ['*'] }} }}\n"
        "tools: { s__x: { egress: true, accepts: anything } }\n"
    )
    assert main(["lint", str(path)]) == 1
    assert main(["serve", str(path)]) == 1
    assert "S002" in capsys.readouterr().out
    assert main(["lint", str(tmp_path / "missing.yaml")]) == 2


def test_verify_audit_notices_a_truncated_log(tmp_path: Path) -> None:
    path = str(tmp_path / "s.db")
    store = Store(path)
    store.audit("one")
    store.audit("two")
    _, head = store.verify_audit()
    assert main(["verify-audit", path, "--expect-head", head]) == 0
    store._db.execute("DELETE FROM audit WHERE seq=2")
    store.close()
    assert main(["verify-audit", path]) == 0
    assert main(["verify-audit", path, "--expect-head", head]) == 1
