import sqlite3
import threading
from pathlib import Path

import pytest

from sluice.labels import Label
from sluice.store import Store


def request(store: Store, fingerprint: str = "f", ttl: int = 60) -> str:
    return store.request_approval(
        fingerprint=fingerprint,
        context="a/c",
        tool="t__pay",
        args={"amount": 5},
        arg_labels={"amount": Label()},
        label=Label(True),
        reasons=("why",),
        ttl=ttl,
    )[0]


def test_labels_and_handle_ids_survive_a_restart(tmp_path: Path) -> None:
    path = str(tmp_path / "s.db")
    first = Store(path)
    first.raise_label("a/c", "a", "c", Label(True))
    first.raise_label("a/c", "a", "c", Label(False, frozenset({"hr"})))
    assert first.next_handle("a/c") == "h1"
    first.close()
    second = Store(path)
    assert second.label("a/c") == Label(True, frozenset({"hr"}))
    assert second.next_handle("a/c") == "h2"
    second.close()


def test_concurrent_processes_spend_an_approval_once(tmp_path: Path) -> None:
    path = str(tmp_path / "s.db")
    store = Store(path)
    store.settle_approval(request(store), True)
    wins: list[bool] = []
    barrier = threading.Barrier(8)

    def spend() -> None:
        own = Store(path)
        barrier.wait()
        wins.append(own.consume_approval("f"))
        own.close()

    threads = [threading.Thread(target=spend) for _ in range(8)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert len(wins) == 8 and wins.count(True) == 1
    store.close()


def test_approvals_expire_and_arguments_are_forgotten() -> None:
    now = [1000.0]
    store = Store(":memory:", clock=lambda: now[0])
    settled, stale = request(store, "one"), request(store, "two")
    assert store.settle_approval(settled, True)
    now[0] += 61
    assert not store.consume_approval("one")
    assert not store.settle_approval(stale, True)
    assert store.pending_approvals() == []
    assert store._db.execute("SELECT count(args) FROM approvals").fetchone()[0] == 0


def test_audit_detects_edits_removals_and_forgery(tmp_path: Path) -> None:
    path = str(tmp_path / "s.db")
    store = Store(path, audit_key=b"k")
    for number in range(5):
        store.audit("call", "a/c", "t__x", number=number)
    entries, head = store.verify_audit()
    assert entries == 5

    def tampered(sql: str) -> None:
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS backup AS SELECT * FROM audit")
            db.execute(sql)
        db.close()
        with pytest.raises(ValueError, match="broken"):
            store.verify_audit()
        with sqlite3.connect(path) as db:
            db.execute("DELETE FROM audit")
            db.execute("INSERT INTO audit SELECT * FROM backup")
        db.close()

    tampered("UPDATE audit SET detail='{}' WHERE seq=3")
    tampered("DELETE FROM audit WHERE seq=3")
    tampered("DELETE FROM audit WHERE seq=1")
    assert store.verify_audit() == (5, head)
    with pytest.raises(ValueError):
        Store(path, audit_key=b"wrong").verify_audit()
