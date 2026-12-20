"""SQLite persistence: context labels, approvals, tool pins and the audit chain."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from .labels import BOTTOM, Label

_SCHEMA = """
CREATE TABLE IF NOT EXISTS contexts (
  id TEXT PRIMARY KEY, agent TEXT NOT NULL, name TEXT NOT NULL,
  label TEXT NOT NULL, next_handle INTEGER NOT NULL DEFAULT 1, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, context TEXT NOT NULL, tool TEXT NOT NULL,
  args TEXT, arg_labels TEXT NOT NULL, label TEXT NOT NULL, reasons TEXT NOT NULL,
  status TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL);
CREATE INDEX IF NOT EXISTS approvals_lookup ON approvals (fingerprint, status);
CREATE TABLE IF NOT EXISTS pins (
  tool TEXT PRIMARY KEY, approved TEXT, seen TEXT NOT NULL, definition TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, context TEXT, tool TEXT,
  detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
"""

GENESIS = "0" * 64


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class Store:
    def __init__(
        self, path: str, audit_key: bytes = b"", clock: Callable[[], float] = time.time
    ) -> None:
        self._db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA secure_delete=ON")
        self._db.executescript(_SCHEMA)
        self._key = audit_key
        self._clock = clock

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        # IMMEDIATE takes the write lock before reading, so read-modify-write is atomic
        # even when several gateway processes share the file.
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield self._db
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    # -- contexts ---------------------------------------------------------------------------

    def label(self, context: str) -> Label:
        row = self._db.execute("SELECT label FROM contexts WHERE id=?", (context,)).fetchone()
        return Label.from_dict(json.loads(row["label"])) if row else BOTTOM

    def raise_label(self, context: str, agent: str, name: str, label: Label) -> Label:
        """Join ``label`` into the context. There is no operation that lowers one."""
        with self._write() as db:
            joined = self.label(context).join(label)
            db.execute(
                "INSERT INTO contexts (id, agent, name, label, updated) VALUES (?,?,?,?,?) "
                "ON CONFLICT (id) DO UPDATE SET label=excluded.label, updated=excluded.updated",
                (context, agent, name, canonical(joined.to_dict()), self._clock()),
            )
        return joined

    def next_handle(self, context: str) -> str:
        """Ids survive restarts and are never reused, so an approval can name a handle."""
        with self._write() as db:
            row = db.execute(
                "UPDATE contexts SET next_handle=next_handle+1 WHERE id=? "
                "RETURNING next_handle-1 AS n",
                (context,),
            ).fetchone()
        return f"h{row['n']}"

    def contexts(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._db.execute(
            "SELECT id, agent, name, label, updated FROM contexts ORDER BY updated DESC LIMIT ?",
            (limit,),
        )
        return [{**dict(row), "label": json.loads(row["label"])} for row in rows]

    # -- approvals --------------------------------------------------------------------------

    def consume_approval(self, fingerprint: str) -> bool:
        """Spend an approval. Exactly one caller wins even under concurrent retries."""
        with self._write() as db:
            row = db.execute(
                "UPDATE approvals SET status='used', args=NULL WHERE id = ("
                "  SELECT id FROM approvals WHERE fingerprint=? AND status='approved' "
                "  AND expires>? LIMIT 1) RETURNING id",
                (fingerprint, self._clock()),
            ).fetchone()
        return row is not None

    def request_approval(
        self,
        *,
        fingerprint: str,
        context: str,
        tool: str,
        args: dict[str, Any],
        arg_labels: dict[str, Label],
        label: Label,
        reasons: tuple[str, ...],
        ttl: int,
    ) -> tuple[str, str]:
        """Return (id, status), reusing a live pending or denied request for the same call."""
        now = self._clock()
        with self._write() as db:
            live = db.execute(
                "SELECT id, status FROM approvals WHERE fingerprint=? "
                "AND status IN ('pending','denied') AND expires>?",
                (fingerprint, now),
            ).fetchone()
            if live:
                return live["id"], live["status"]
            approval = f"apr_{secrets.token_hex(8)}"
            db.execute(
                "INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,'pending',?,?)",
                (
                    approval,
                    fingerprint,
                    context,
                    tool,
                    canonical(args),
                    canonical({k: v.to_dict() for k, v in arg_labels.items()}),
                    canonical(label.to_dict()),
                    canonical(reasons),
                    now,
                    now + ttl,
                ),
            )
        return approval, "pending"

    def settle_approval(self, approval: str, approve: bool) -> bool:
        with self._write() as db:
            changed = db.execute(
                "UPDATE approvals SET status=? WHERE id=? AND status='pending' AND expires>?",
                ("approved" if approve else "denied", approval, self._clock()),
            ).rowcount
            self._forget_args(db)
        return changed == 1

    def pending_approvals(self) -> list[dict[str, Any]]:
        with self._write() as db:
            self._forget_args(db)
        rows = self._db.execute(
            "SELECT id, context, tool, args, arg_labels, label, reasons, created, expires "
            "FROM approvals WHERE status='pending' AND expires>? ORDER BY created",
            (self._clock(),),
        )
        decoded = ("args", "arg_labels", "label", "reasons")
        return [{**dict(r), **{key: json.loads(r[key]) for key in decoded}} for r in rows]

    def _forget_args(self, db: sqlite3.Connection) -> None:
        # Reviewers need the real values; nobody does once the request is settled.
        db.execute(
            "UPDATE approvals SET args=NULL WHERE args IS NOT NULL "
            "AND (status<>'pending' OR expires<=?)",
            (self._clock(),),
        )

    # -- tool pins --------------------------------------------------------------------------

    def observe_tool(self, tool: str, definition: dict[str, Any], trust_first: bool) -> str:
        """Record a tool definition. Returns 'ok', 'new' or 'changed'."""
        text = canonical(definition)
        digest = hashlib.sha256(text.encode()).hexdigest()
        with self._write() as db:
            row = db.execute("SELECT approved FROM pins WHERE tool=?", (tool,)).fetchone()
            approved = row["approved"] if row else (digest if trust_first else None)
            db.execute(
                "INSERT INTO pins VALUES (?,?,?,?) ON CONFLICT (tool) DO UPDATE "
                "SET seen=excluded.seen, definition=excluded.definition",
                (tool, approved, digest, text),
            )
        if approved is None:
            return "new"
        return "ok" if approved == digest else "changed"

    def pins(self) -> list[dict[str, Any]]:
        rows = self._db.execute("SELECT * FROM pins ORDER BY tool")
        return [
            {
                "tool": r["tool"],
                "seen": r["seen"],
                "status": "new"
                if r["approved"] is None
                else ("ok" if r["approved"] == r["seen"] else "changed"),
                "definition": json.loads(r["definition"]),
            }
            for r in rows
        ]

    def approve_pin(self, tool: str, digest: str) -> bool:
        """``digest`` is the definition the reviewer read; a later change is not approved."""
        with self._write() as db:
            return (
                db.execute(
                    "UPDATE pins SET approved=seen WHERE tool=? AND seen=?", (tool, digest)
                ).rowcount
                == 1
            )

    # -- audit ------------------------------------------------------------------------------

    def mac(self, text: str) -> str:
        return hmac.new(self._key, text.encode(), hashlib.sha256).hexdigest()

    def audit(
        self, kind: str, context: str | None = None, tool: str | None = None, **detail: Any
    ) -> None:
        with self._write() as db:
            last = db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, GENESIS)
            entry = [seq, self._clock(), kind, context, tool, canonical(detail), prev]
            db.execute(
                "INSERT INTO audit VALUES (?,?,?,?,?,?,?,?)", (*entry, self.mac(canonical(entry)))
            )

    def audit_tail(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self._db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,))
        return [{**dict(row), "detail": json.loads(row["detail"])} for row in rows]

    def verify_audit(self) -> tuple[int, str]:
        """Return (entries, head hash). Raises ValueError at the first broken link.

        Truncating the tail leaves a valid shorter chain, so compare the returned head with
        one recorded elsewhere."""
        prev, count = GENESIS, 0
        for row in self._db.execute("SELECT * FROM audit ORDER BY seq"):
            *entry, digest = tuple(row)
            intact = entry[0] == count + 1 and entry[6] == prev
            if not intact or not hmac.compare_digest(self.mac(canonical(entry)), digest):
                raise ValueError(f"audit chain is broken at entry {entry[0]}")
            prev, count = digest, count + 1
        return count, prev
