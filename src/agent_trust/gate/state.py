"""Persistent gate state: proof nonces and last-seen registry snapshots.

The CLI creates a new gate process for each command. Without persistence, a
proof could be replayed and an old snapshot accepted after a restart. The CLI
uses this store; the library falls back to in-memory state only when no store is
configured.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from agent_trust.core import verify
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import VerificationError

SCHEMA = """
CREATE TABLE IF NOT EXISTS nonces (
    nonce TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
    registry_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    merkle_root TEXT NOT NULL
);
"""


class GateStateStore:
    """A small SQLite store for replay and rollback protection."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout = 5000")
        self.connection.executescript(SCHEMA)

    def close(self) -> None:
        self.connection.close()

    def consume_nonce(self, nonce: str, *, expires_at: int, now: int) -> bool:
        """Return True if the nonce is new; store it. False means replay."""

        self.connection.execute("DELETE FROM nonces WHERE expires_at <= ?", (now,))
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute(
                "SELECT nonce FROM nonces WHERE nonce = ?", (nonce,)
            ).fetchone()
            if row is not None:
                self.connection.execute("ROLLBACK")
                return False
            self.connection.execute(
                "INSERT INTO nonces(nonce, expires_at) VALUES (?, ?)",
                (nonce, expires_at),
            )
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        else:
            self.connection.execute("COMMIT")
            return True

    def last_seen(self, registry_id: str) -> verify.SeenSnapshot | None:
        row = self.connection.execute(
            "SELECT registry_id, version, merkle_root FROM snapshots WHERE registry_id = ?",
            (registry_id,),
        ).fetchone()
        if row is None:
            return None
        return verify.SeenSnapshot(
            registry_id=str(row["registry_id"]),
            version=int(row["version"]),
            merkle_root=str(row["merkle_root"]),
        )

    def set_last_seen(self, seen: verify.SeenSnapshot) -> None:
        """Advance the last-seen snapshot monotonically.

        Two gate processes can race. A newer snapshot must never be replaced by
        an older one, and two different roots at the same version are an
        equivocation. Both are denials, not silent overwrites.
        """

        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute(
                "SELECT version, merkle_root FROM snapshots WHERE registry_id = ?",
                (seen.registry_id,),
            ).fetchone()
            if row is None:
                self.connection.execute(
                    "INSERT INTO snapshots(registry_id, version, merkle_root) VALUES (?, ?, ?)",
                    (seen.registry_id, seen.version, seen.merkle_root),
                )
            elif seen.version < int(row["version"]):
                raise VerificationError(
                    DenyReason.REGISTRY_ROLLBACK,
                    "another process advanced the registry version",
                )
            elif seen.version == int(row["version"]) and seen.merkle_root != str(
                row["merkle_root"]
            ):
                raise VerificationError(
                    DenyReason.REGISTRY_EQUIVOCATION,
                    "another process saw a different root at the same version",
                )
            elif seen.version > int(row["version"]):
                self.connection.execute(
                    "UPDATE snapshots SET version = ?, merkle_root = ? WHERE registry_id = ?",
                    (seen.version, seen.merkle_root, seen.registry_id),
                )
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        else:
            self.connection.execute("COMMIT")
