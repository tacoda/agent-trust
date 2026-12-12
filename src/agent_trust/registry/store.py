"""SQLite persistence for the registry.

The store is deliberately small. It holds canonical entity payloads, an
append-only event chain, and an idempotency table. It makes no policy decision.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from agent_trust.core import canonical, hashing, merkle
from agent_trust.registry.errors import Conflict, IdempotencyConflict, RegistryError

SCHEMA_VERSION = "1"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entities (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    version INTEGER NOT NULL,
    payload TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY,
    entity TEXT NOT NULL,
    operation TEXT NOT NULL,
    before_hash TEXT,
    after_hash TEXT,
    actor TEXT NOT NULL,
    at INTEGER NOT NULL,
    prev_hash TEXT,
    hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency (
    key TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    response TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"""


class Store:
    """A SQLite-backed entity and event store."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(
            self.path,
            isolation_level=None,
            check_same_thread=False,
        )
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        if self.path != ":memory:":
            self.connection.execute("PRAGMA journal_mode = WAL")

    def close(self) -> None:
        self.connection.close()

    def initialize(self, registry_id: str) -> None:
        """Create the schema and bind this database to one registry id."""

        self.connection.executescript(SCHEMA)
        with self.transaction():
            existing = self.meta("registry_id")
            if existing is not None and existing != registry_id:
                raise RegistryError(f"database belongs to {existing!r}, not {registry_id!r}")
            if existing is None:
                self.set_meta("registry_id", registry_id)
                self.set_meta("schema_version", SCHEMA_VERSION)
                self.set_meta("last_snapshot_version", "0")
                self.set_meta("last_snapshot_root", merkle.EMPTY_ROOT)

    @contextmanager
    def transaction(self) -> Iterator[None]:
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        else:
            self.connection.execute("COMMIT")

    def meta(self, key: str) -> str | None:
        row = self.connection.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row["value"])

    def set_meta(self, key: str, value: str) -> None:
        self.connection.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    @property
    def registry_id(self) -> str:
        value = self.meta("registry_id")
        if value is None:
            raise RegistryError("store is not initialized")
        return value

    @property
    def version(self) -> int:
        row = self.connection.execute("SELECT MAX(seq) AS seq FROM events").fetchone()
        return 0 if row is None or row["seq"] is None else int(row["seq"])

    def entity(self, entity_id: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT payload FROM entities WHERE id = ?", (entity_id,)
        ).fetchone()
        if row is None:
            return None
        return canonical.decode(row["payload"])

    def entities(self, kind: str | None = None) -> list[dict[str, Any]]:
        if kind is None:
            rows = self.connection.execute("SELECT payload FROM entities ORDER BY id").fetchall()
        else:
            rows = self.connection.execute(
                "SELECT payload FROM entities WHERE kind = ? ORDER BY id", (kind,)
            ).fetchall()
        return [canonical.decode(row["payload"]) for row in rows]

    def entity_count(self) -> int:
        row = self.connection.execute("SELECT COUNT(*) AS n FROM entities").fetchone()
        return int(row["n"]) if row is not None else 0

    def put_entity(self, entity: Mapping[str, Any], *, now: int) -> None:
        entity_id = entity["id"]
        kind = entity["kind"]
        version = entity["version"]
        payload = canonical.encode(entity).decode("utf-8")
        self.connection.execute(
            "INSERT INTO entities(id, kind, version, payload, updated_at) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET "
            "kind = excluded.kind, version = excluded.version, "
            "payload = excluded.payload, updated_at = excluded.updated_at",
            (entity_id, kind, version, payload, now),
        )

    def last_event(self) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT seq, entity, operation, before_hash, after_hash, actor, at, "
            "prev_hash, hash FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return None if row is None else dict(row)

    def event(self, seq: int) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT seq, entity, operation, before_hash, after_hash, actor, at, "
            "prev_hash, hash FROM events WHERE seq = ?",
            (seq,),
        ).fetchone()
        return None if row is None else dict(row)

    def append_event(
        self,
        *,
        entity: str,
        operation: str,
        before_hash: str | None,
        after_hash: str | None,
        actor: str,
        at: int,
    ) -> dict[str, Any]:
        last = self.last_event()
        seq = (int(last["seq"]) if last is not None else 0) + 1
        prev_hash = None if last is None else str(last["hash"])
        body = {
            "kind": "event",
            "seq": seq,
            "entity": entity,
            "operation": operation,
            "before_hash": before_hash,
            "after_hash": after_hash,
            "actor": actor,
            "at": at,
            "prev_hash": prev_hash,
        }
        event_hash = hashing.canonical_digest(body)
        self.connection.execute(
            "INSERT INTO events(seq, entity, operation, before_hash, after_hash, "
            "actor, at, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                seq,
                entity,
                operation,
                before_hash,
                after_hash,
                actor,
                at,
                prev_hash,
                event_hash,
            ),
        )
        return {**body, "hash": event_hash}

    def events(self, since: int = 0) -> list[dict[str, Any]]:
        rows = self.connection.execute(
            "SELECT seq, entity, operation, before_hash, after_hash, actor, at, "
            "prev_hash, hash FROM events WHERE seq > ? ORDER BY seq",
            (since,),
        ).fetchall()
        return [dict(row) for row in rows]

    def idempotency_lookup(self, key: str, request_hash: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT request_hash, response FROM idempotency WHERE key = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        if row["request_hash"] != request_hash:
            raise IdempotencyConflict("idempotency key was used for another request")
        return canonical.decode(row["response"])

    def idempotency_store(
        self, key: str, request_hash: str, response: Mapping[str, Any], *, now: int
    ) -> None:
        payload = canonical.encode(response).decode("utf-8")
        try:
            self.connection.execute(
                "INSERT INTO idempotency(key, request_hash, response, created_at) "
                "VALUES (?, ?, ?, ?)",
                (key, request_hash, payload, now),
            )
        except sqlite3.IntegrityError as exc:
            raise Conflict("idempotency key already exists") from exc
