from __future__ import annotations

import copy

import pytest

from agent_trust import crypto, models
from agent_trust.attest import (
    AttestationAdapter,
    DefinitionManifest,
    MissingLauncher,
    UnsupportedStrength,
    launcher_adapter,
    self_adapter,
    verify_evidence,
)
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import InvalidSignatureError, VerificationError

T0 = 1_786_000_000


def manifest() -> DefinitionManifest:
    return DefinitionManifest(
        model="gpt-5",
        prompt="You are a release bot.",
        tools=("github.issue.read",),
        config={"temperature": 0},
        harness="open-refinery",
    )


def test_manifest_digest_is_stable():
    value = manifest()
    assert value.digest() == value.digest()
    assert value.digest().startswith("sha256:")
    assert DefinitionManifest.from_dict(value.to_dict()).digest() == value.digest()


def test_self_evidence(keys):
    adapter = self_adapter(keys.attest)
    evidence = adapter.measure(manifest(), "instance:run-01", now=T0)
    trust = crypto.TrustStore.from_public_keys(keys.attest.public_text)
    payload = verify_evidence(evidence, trust, minimum="self", now=T0 + 1)
    assert payload.definition_digest == manifest().digest()
    assert payload.instance == "instance:run-01"
    assert payload.strength is models.AttestationStrength.SELF
    assert payload.launcher is None
    assert payload.environment_digest is None


def test_launcher_evidence(keys):
    adapter = launcher_adapter(keys.attest, "launcher:open-refinery")
    evidence = adapter.measure(
        manifest(),
        "instance:run-01",
        now=T0,
        environment={"container": "sha256:" + "11" * 32},
    )
    trust = crypto.TrustStore.from_public_keys(keys.attest.public_text)
    payload = verify_evidence(evidence, trust, minimum="launcher", now=T0 + 1)
    assert payload.strength is models.AttestationStrength.LAUNCHER
    assert payload.launcher == "launcher:open-refinery"
    assert payload.environment_digest is not None


def test_launcher_requires_launcher(keys):
    with pytest.raises(MissingLauncher):
        AttestationAdapter(keys.attest, strength="launcher")


def test_adapter_cannot_change_strength(keys):
    adapter = self_adapter(keys.attest)
    with pytest.raises(UnsupportedStrength):
        adapter.measure(manifest(), "instance:run-01", now=T0, strength="launcher")


def test_tampered_evidence_fails(keys):
    adapter = self_adapter(keys.attest)
    evidence = adapter.measure(manifest(), "instance:run-01", now=T0)
    tampered = copy.deepcopy(evidence)
    tampered["payload"]["definition_digest"] = "sha256:" + "00" * 32
    trust = crypto.TrustStore.from_public_keys(keys.attest.public_text)
    with pytest.raises(InvalidSignatureError):
        verify_evidence(tampered, trust, minimum="self", now=T0 + 1)


def test_minimum_strength(keys):
    adapter = self_adapter(keys.attest)
    evidence = adapter.measure(manifest(), "instance:run-01", now=T0)
    trust = crypto.TrustStore.from_public_keys(keys.attest.public_text)
    with pytest.raises(VerificationError) as excinfo:
        verify_evidence(evidence, trust, minimum="launcher", now=T0 + 1)
    assert str(excinfo.value.reason) == DenyReason.ATTESTATION_TOO_WEAK


def test_measure_accepts_digest_and_mapping(keys):
    adapter = self_adapter(keys.attest)
    trust = crypto.TrustStore.from_public_keys(keys.attest.public_text)
    digest = manifest().digest()
    evidence = adapter.measure(digest, "instance:run-01", now=T0)
    assert verify_evidence(evidence, trust, minimum="self", now=T0 + 1).definition_digest == digest
    evidence = adapter.measure(manifest().to_dict(), "instance:run-01", now=T0)
    assert verify_evidence(evidence, trust, minimum="self", now=T0 + 1).definition_digest == digest
