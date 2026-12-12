from __future__ import annotations

import copy
import json

import pytest

from agent_trust import crypto, models
from agent_trust.core.errors import AgentTrustError
from agent_trust.evidence import DuplicateReceipt, EvidenceError, EvidenceStore, verify_bundle

T0 = 1_786_000_000


def receipt_payload(receipt_id: str = "receipt:01", *, at: int = T0) -> dict:
    payload = models.ReceiptPayload(
        id=receipt_id,
        decision="allow",
        reason="allowed",
        credential_hash="sha256:" + "11" * 32,
        account="account:deploy-bot",
        action="github.issue.read",
        resource="repo:acme/widgets",
        input_hash="sha256:" + "22" * 32,
        registry_id="registry:acme",
        registry_version=5,
        merkle_root="sha256:" + "33" * 32,
        at=at,
        gate="gate:acme",
        claims={},
        ext={},
    )
    return payload.model_dump(mode="json")


def make_envelope(keys, receipt_id: str = "receipt:01", *, at: int = T0) -> dict:
    return crypto.sign(
        receipt_payload(receipt_id, at=at),
        models.RECEIPT_TYPE,
        keys.gate,
    )


def store(keys, tmp_path) -> EvidenceStore:
    return EvidenceStore(
        tmp_path / "evidence.db",
        crypto.TrustStore.from_public_keys(keys.gate.public_text),
    )


def test_append_get_verify_export(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        envelope = make_envelope(keys)
        record = evidence.append(envelope, now=T0 + 1)
        assert record.seq == 1
        assert record.id == "receipt:01"
        assert record.prev_hash is None
        assert evidence.get("receipt:01").envelope == envelope
        assert evidence.last().seq == 1
        assert evidence.checkpoint()["seq"] == 1
        report = evidence.verify()
        assert report.ok, report.errors
        assert report.count == 1
        bundle = evidence.export(now=T0 + 2)
        assert bundle["format"] == "agent-trust.evidence.bundle.v1"
        assert "keys" not in bundle
        assert verify_bundle(
            bundle,
            crypto.TrustStore.from_public_keys(keys.gate.public_text),
            now=T0 + 3,
        ).ok
    finally:
        evidence.close()


def test_signed_checkpoint_detects_truncation(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        evidence.append(make_envelope(keys, "receipt:01"), now=T0 + 1)
        evidence.append(make_envelope(keys, "receipt:02", at=T0 + 1), now=T0 + 2)
        checkpoint = evidence.signed_checkpoint(
            keys.gate,
            now=T0 + 3,
            gate_id="gate:acme",
        )
        assert evidence.verify(checkpoint=checkpoint, now=T0 + 4).ok
        evidence.connection.execute("DELETE FROM receipts WHERE seq = 2")
        report = evidence.verify(checkpoint=checkpoint, now=T0 + 5)
        assert not report.ok
        assert any("shorter" in error for error in report.errors)
    finally:
        evidence.close()


def test_signed_checkpoint_rejects_tampering(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        evidence.append(make_envelope(keys), now=T0 + 1)
        checkpoint = evidence.signed_checkpoint(
            keys.gate,
            now=T0 + 2,
            gate_id="gate:acme",
        )
        checkpoint["payload"]["hash"] = "sha256:" + "00" * 32
        report = evidence.verify(checkpoint=checkpoint, now=T0 + 3)
        assert not report.ok
        assert any("checkpoint" in error for error in report.errors)
    finally:
        evidence.close()


def test_export_carries_signed_checkpoint(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        evidence.append(make_envelope(keys), now=T0 + 1)
        checkpoint = evidence.signed_checkpoint(
            keys.gate,
            now=T0 + 2,
            gate_id="gate:acme",
        )
        bundle = evidence.export(now=T0 + 2, checkpoint=checkpoint)
        trust = crypto.TrustStore.from_public_keys(keys.gate.public_text)
        assert verify_bundle(bundle, trust, now=T0 + 3).ok
        bundle["receipts"] = []
        report = verify_bundle(bundle, trust, now=T0 + 3)
        assert not report.ok
        assert any("shorter" in error for error in report.errors)
    finally:
        evidence.close()


def test_signed_checkpoint_requires_trusted_gate_key(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        evidence.append(make_envelope(keys), now=T0 + 1)
        with pytest.raises(EvidenceError):
            evidence.signed_checkpoint(keys.attacker, now=T0 + 2, gate_id="gate:acme")
    finally:
        evidence.close()


def test_duplicate_same_bytes_is_idempotent(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        envelope = make_envelope(keys)
        first = evidence.append(envelope, now=T0 + 1)
        second = evidence.append(envelope, now=T0 + 2)
        assert first == second
        assert evidence.checkpoint()["seq"] == 1
    finally:
        evidence.close()


def test_duplicate_different_bytes_is_rejected(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        evidence.append(make_envelope(keys), now=T0 + 1)
        with pytest.raises(DuplicateReceipt):
            evidence.append(make_envelope(keys, at=T0 + 1), now=T0 + 2)
    finally:
        evidence.close()


def test_tampered_receipt_is_rejected_on_append(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        envelope = make_envelope(keys)
        tampered = copy.deepcopy(envelope)
        tampered["payload"]["decision"] = "deny"
        with pytest.raises(AgentTrustError):
            evidence.append(tampered, now=T0 + 1)
        assert evidence.checkpoint()["seq"] == 0
    finally:
        evidence.close()


def test_verify_detects_stored_tampering(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        evidence.append(make_envelope(keys), now=T0 + 1)
        row = evidence.connection.execute("SELECT envelope FROM receipts WHERE seq = 1").fetchone()
        envelope = json.loads(row["envelope"])
        envelope["payload"]["reason"] = "tampered"
        evidence.connection.execute(
            "UPDATE receipts SET envelope = ? WHERE seq = 1",
            (json.dumps(envelope),),
        )
        report = evidence.verify()
        assert not report.ok
        assert any("receipt" in error for error in report.errors)
    finally:
        evidence.close()


def test_verify_detects_chain_break(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        evidence.append(make_envelope(keys, "receipt:01"), now=T0 + 1)
        evidence.append(make_envelope(keys, "receipt:02", at=T0 + 1), now=T0 + 2)
        evidence.connection.execute(
            "UPDATE receipts SET prev_hash = ? WHERE seq = 2",
            ("sha256:" + "00" * 32,),
        )
        report = evidence.verify()
        assert not report.ok
        assert any("chain break" in error for error in report.errors)
    finally:
        evidence.close()


def test_export_bundle_tamper_is_detected(keys, tmp_path):
    evidence = store(keys, tmp_path)
    try:
        evidence.append(make_envelope(keys), now=T0 + 1)
        bundle = evidence.export(now=T0 + 2)
        trust = crypto.TrustStore.from_public_keys(keys.gate.public_text)
        assert verify_bundle(bundle, trust, now=T0 + 3).ok
        bundle["receipts"][0]["envelope"]["payload"]["reason"] = "tampered"
        report = verify_bundle(bundle, trust, now=T0 + 3)
        assert not report.ok
    finally:
        evidence.close()
