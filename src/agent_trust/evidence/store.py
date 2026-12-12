"""Append-only receipt storage with a hash chain.

The store verifies the gate signature on append and on verification. It holds
no authority keys and makes no allow/deny decision.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_trust.core import canonical, crypto, hashing, models, verify
from agent_trust.core.errors import AgentTrustError
from agent_trust.evidence.errors import DuplicateReceipt, EvidenceError

SCHEMA = """
CREATE TABLE IF NOT EXISTS receipts (
    seq INTEGER PRIMARY KEY,
    id TEXT UNIQUE NOT NULL,
    envelope TEXT NOT NULL,
    gate TEXT NOT NULL,
    at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    prev_hash TEXT,
    hash TEXT NOT NULL
);
"""

BUNDLE_FORMAT = "agent-trust.evidence.bundle.v1"


@dataclass(frozen=True)
class ReceiptRecord:
    seq: int
    id: str
    envelope: dict[str, Any]
    gate: str
    at: int
    received_at: int
    prev_hash: str | None
    hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "id": self.id,
            "envelope": self.envelope,
            "gate": self.gate,
            "at": self.at,
            "received_at": self.received_at,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }


@dataclass(frozen=True)
class EvidenceReport:
    ok: bool
    count: int
    checkpoint: dict[str, Any]
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "count": self.count,
            "checkpoint": self.checkpoint,
            "errors": list(self.errors),
        }


class EvidenceStore:
    """A SQLite-backed append-only receipt log."""

    def __init__(
        self,
        path: str | Path,
        gate_trust_store: crypto.TrustStore,
        *,
        expected_gate_id: str | None = None,
    ) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self.gate_trust_store = gate_trust_store
        self.expected_gate_id = expected_gate_id
        self.connection = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout = 5000")
        self.connection.executescript(SCHEMA)

    def close(self) -> None:
        self.connection.close()

    def append(self, envelope: Mapping[str, Any], *, now: int) -> ReceiptRecord:
        payload = verify.receipt(envelope, self.gate_trust_store, now=now)
        if self.expected_gate_id is not None and payload.gate != self.expected_gate_id:
            raise EvidenceError("receipt is from another gate")
        envelope_bytes = canonical.encode(envelope)

        # Serialize the read of the last hash and the append. Two gate
        # processes must not both claim the same seq or fork the chain.
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            existing = self._by_id(payload.id)
            if existing is not None:
                if canonical.encode(existing.envelope) != envelope_bytes:
                    raise DuplicateReceipt(f"receipt {payload.id!r} already exists")
                self.connection.execute("COMMIT")
                return existing

            last = self.last()
            seq = 1 if last is None else last.seq + 1
            prev_hash = None if last is None else last.hash
            entry_hash = _chain_hash(prev_hash, envelope_bytes)
            self.connection.execute(
                "INSERT INTO receipts(seq, id, envelope, gate, at, received_at, prev_hash, hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    seq,
                    payload.id,
                    envelope_bytes.decode("utf-8"),
                    payload.gate,
                    payload.at,
                    now,
                    prev_hash,
                    entry_hash,
                ),
            )
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        else:
            self.connection.execute("COMMIT")

        return ReceiptRecord(
            seq=seq,
            id=payload.id,
            envelope=dict(envelope),
            gate=payload.gate,
            at=payload.at,
            received_at=now,
            prev_hash=prev_hash,
            hash=entry_hash,
        )

    def get(self, receipt_id: str) -> ReceiptRecord | None:
        return self._by_id(receipt_id)

    def last(self) -> ReceiptRecord | None:
        row = self.connection.execute("SELECT * FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
        return None if row is None else _row(row)

    def list(self, since_seq: int = -1) -> list[ReceiptRecord]:
        rows = self.connection.execute(
            "SELECT * FROM receipts WHERE seq > ? ORDER BY seq", (since_seq,)
        ).fetchall()
        return [_row(row) for row in rows]

    def checkpoint(self) -> dict[str, Any]:
        last = self.last()
        return {
            "seq": 0 if last is None else last.seq,
            "hash": None if last is None else last.hash,
        }

    def signed_checkpoint(
        self,
        key: crypto.KeyPair,
        *,
        now: int,
        gate_id: str | None = None,
    ) -> dict[str, Any]:
        """Sign the current head so an external anchor can detect truncation."""

        if key.kid not in self.gate_trust_store.kids:
            raise EvidenceError("checkpoint key is not a trusted gate key")
        last = self.last()
        gate = gate_id or (None if last is None else last.gate) or self.expected_gate_id
        if gate is None:
            raise EvidenceError("gate_id is required to sign an empty evidence checkpoint")
        payload = models.CheckpointPayload(
            gate=gate,
            seq=0 if last is None else last.seq,
            hash=None if last is None else last.hash,
            at=now,
        )
        return crypto.sign(
            payload.model_dump(mode="json"),
            models.EVIDENCE_CHECKPOINT_TYPE,
            key,
        )

    def verify(
        self,
        *,
        checkpoint: Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> EvidenceReport:
        errors: list[str] = []
        previous_hash: str | None = None
        expected_seq = 1
        records = self.list()
        for record in records:
            if record.seq != expected_seq:
                errors.append(f"seq gap: expected {expected_seq}, got {record.seq}")
            if record.prev_hash != previous_hash:
                errors.append(f"chain break at seq {record.seq}")
            try:
                expected_hash = _chain_hash(record.prev_hash, canonical.encode(record.envelope))
                if expected_hash != record.hash:
                    errors.append(f"hash mismatch at seq {record.seq}")
                receipt = verify.receipt(
                    record.envelope,
                    self.gate_trust_store,
                    now=record.received_at,
                )
                if self.expected_gate_id is not None and receipt.gate != self.expected_gate_id:
                    errors.append(f"receipt {record.id}: wrong gate")
            except AgentTrustError as exc:
                errors.append(f"receipt {record.id}: {exc.reason}")
            previous_hash = record.hash
            expected_seq = record.seq + 1
        if checkpoint is not None:
            try:
                signed = verify.checkpoint(
                    checkpoint,
                    self.gate_trust_store,
                    now=now,
                    expected_gate_id=self.expected_gate_id,
                )
                last = self.last()
                local_seq = 0 if last is None else last.seq
                if signed.seq > local_seq:
                    errors.append("evidence log is shorter than the signed checkpoint")
                elif signed.seq > 0:
                    record = self._by_seq(signed.seq)
                    if record is None:
                        errors.append(f"checkpoint seq {signed.seq} is not in the evidence log")
                    elif record.hash != signed.hash:
                        errors.append("checkpoint hash does not match the evidence chain")
            except AgentTrustError as exc:
                errors.append(f"checkpoint: {exc.reason}")
        return EvidenceReport(
            ok=not errors,
            count=len(records),
            checkpoint=self.checkpoint(),
            errors=tuple(errors),
        )

    def export(
        self,
        *,
        now: int,
        checkpoint: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        bundle = {
            "format": BUNDLE_FORMAT,
            "created_at": now,
            "checkpoint": self.checkpoint(),
            "receipts": [record.to_dict() for record in self.list()],
        }
        if checkpoint is not None:
            bundle["signed_checkpoint"] = dict(checkpoint)
        return bundle

    def _by_id(self, receipt_id: str) -> ReceiptRecord | None:
        row = self.connection.execute(
            "SELECT * FROM receipts WHERE id = ?", (receipt_id,)
        ).fetchone()
        return None if row is None else _row(row)

    def _by_seq(self, seq: int) -> ReceiptRecord | None:
        row = self.connection.execute("SELECT * FROM receipts WHERE seq = ?", (seq,)).fetchone()
        return None if row is None else _row(row)


def verify_bundle(
    bundle: Mapping[str, Any],
    gate_trust_store: crypto.TrustStore,
    *,
    now: int,
) -> EvidenceReport:
    """Verify an exported receipt bundle and its hash chain."""

    if bundle.get("format") != BUNDLE_FORMAT:
        raise EvidenceError("unknown evidence bundle format")
    receipts = bundle.get("receipts")
    if not isinstance(receipts, list):
        raise EvidenceError("evidence bundle has no receipts list")

    errors: list[str] = []
    previous_hash: str | None = None
    expected_seq = 1
    for item in receipts:
        if not isinstance(item, Mapping):
            errors.append("receipt entry is not an object")
            continue
        try:
            envelope = item["envelope"]
            seq = int(item["seq"])
            prev_hash = item.get("prev_hash")
            entry_hash = str(item["hash"])
            if seq != expected_seq:
                errors.append(f"seq gap: expected {expected_seq}, got {seq}")
            if prev_hash != previous_hash:
                errors.append(f"chain break at seq {seq}")
            expected_hash = _chain_hash(prev_hash, canonical.encode(envelope))
            if expected_hash != entry_hash:
                errors.append(f"hash mismatch at seq {seq}")
            verify.receipt(envelope, gate_trust_store, now=now)
            previous_hash = entry_hash
            expected_seq = seq + 1
        except (KeyError, TypeError, ValueError, AgentTrustError) as exc:
            errors.append(f"invalid receipt entry {item.get('seq')}: {exc}")

    checkpoint = bundle.get("checkpoint", {})
    if errors:
        return EvidenceReport(
            ok=False,
            count=len(receipts),
            checkpoint=checkpoint,
            errors=tuple(errors),
        )
    expected_checkpoint = {
        "seq": 0 if not receipts else receipts[-1]["seq"],
        "hash": None if not receipts else receipts[-1]["hash"],
    }
    if checkpoint != expected_checkpoint:
        errors.append("checkpoint does not match the receipt chain")
    signed_checkpoint = bundle.get("signed_checkpoint")
    if signed_checkpoint is not None:
        try:
            signed = verify.checkpoint(signed_checkpoint, gate_trust_store, now=now)
            if signed.seq > len(receipts):
                errors.append("bundle is shorter than the signed checkpoint")
            elif signed.seq > 0:
                entry = next((item for item in receipts if int(item["seq"]) == signed.seq), None)
                if entry is None:
                    errors.append(f"signed checkpoint seq {signed.seq} is missing from the bundle")
                elif entry.get("hash") != signed.hash:
                    errors.append("signed checkpoint hash does not match the bundle")
        except (KeyError, TypeError, ValueError, AgentTrustError) as exc:
            errors.append(f"signed checkpoint: {exc}")
    return EvidenceReport(
        ok=not errors,
        count=len(receipts),
        checkpoint=checkpoint,
        errors=tuple(errors),
    )


def _chain_hash(prev_hash: str | None, envelope_bytes: bytes) -> str:
    previous = b"" if prev_hash is None else hashing.parse_digest(prev_hash)
    return hashing.sha256_digest(b"agent-trust.evidence.v1" + previous + envelope_bytes)


def _row(row: sqlite3.Row) -> ReceiptRecord:
    return ReceiptRecord(
        seq=int(row["seq"]),
        id=str(row["id"]),
        envelope=canonical.decode(row["envelope"]),
        gate=str(row["gate"]),
        at=int(row["at"]),
        received_at=int(row["received_at"]),
        prev_hash=row["prev_hash"],
        hash=str(row["hash"]),
    )
