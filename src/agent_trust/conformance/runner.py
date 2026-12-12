"""Fixture loading and execution for the Agent Trust conformance suite."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_trust.core import canonical, crypto, merkle, models, scope, verify
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import AgentTrustError

FIXTURE_SUFFIX = ".json"
KEYS_FILE = "keys.json"


class FixtureError(ValueError):
    """A fixture file is malformed."""


@dataclass(frozen=True)
class KeyFixture:
    name: str
    pair: crypto.KeyPair

    @property
    def public_key(self) -> str:
        return self.pair.public_text

    @property
    def kid(self) -> str:
        return self.pair.kid


@dataclass(frozen=True)
class FixtureSet:
    root: Path
    suite: str
    keys: dict[str, KeyFixture]
    cases: tuple[dict[str, Any], ...]

    def trust_store(self, names: Sequence[str]) -> crypto.TrustStore:
        try:
            keys = [self.keys[name].public_key for name in names]
        except KeyError as exc:
            raise FixtureError(f"unknown key fixture: {exc.args[0]!r}") from exc
        return crypto.TrustStore.from_public_keys(*keys)


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    kind: str
    passed: bool
    expected: Any
    actual: Any
    error: str | None = None


@dataclass(frozen=True)
class SuiteResult:
    suite: str
    cases: tuple[CaseResult, ...]

    @property
    def passed(self) -> int:
        return sum(1 for case in self.cases if case.passed)

    @property
    def failed(self) -> int:
        return len(self.cases) - self.passed

    @property
    def ok(self) -> bool:
        return self.failed == 0


def load_fixtures(root: str | Path) -> FixtureSet:
    """Load ``keys.json`` and every case file in ``root``."""

    path = Path(root)
    if not path.is_dir():
        raise FixtureError(f"fixture directory does not exist: {path}")

    keys_path = path / KEYS_FILE
    if not keys_path.exists():
        raise FixtureError(f"missing {KEYS_FILE} in {path}")
    keys_document = _read_json(keys_path)
    keys = _load_keys(keys_document)

    suite = keys_document.get("suite", "agent-trust/v0.1")
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for case_path in sorted(path.glob(f"*{FIXTURE_SUFFIX}")):
        if case_path.name == KEYS_FILE:
            continue
        document = _read_json(case_path)
        file_suite = document.get("suite", suite)
        if file_suite != suite:
            raise FixtureError(
                f"{case_path.name} declares suite {file_suite!r}, expected {suite!r}"
            )
        for case in document.get("cases", []):
            _validate_case(case, case_path)
            if case["id"] in seen:
                raise FixtureError(f"duplicate case id: {case['id']!r}")
            seen.add(case["id"])
            cases.append(case)

    return FixtureSet(root=path, suite=suite, keys=keys, cases=tuple(cases))


def run_suite(
    fixtures: FixtureSet,
    *,
    case_globs: Sequence[str] | None = None,
    fail_fast: bool = False,
) -> SuiteResult:
    """Run every matching case and return the results."""

    import fnmatch

    selected = [
        case
        for case in fixtures.cases
        if not case_globs or any(fnmatch.fnmatchcase(case["id"], pattern) for pattern in case_globs)
    ]
    results: list[CaseResult] = []
    for case in selected:
        result = _run_case(case, fixtures)
        results.append(result)
        if fail_fast and not result.passed:
            break
    return SuiteResult(suite=fixtures.suite, cases=tuple(results))


def _run_case(case: Mapping[str, Any], fixtures: FixtureSet) -> CaseResult:
    case_id = case["id"]
    kind = case["kind"]
    try:
        actual = _dispatch(kind, case, fixtures)
        passed = _matches(case, actual)
        return CaseResult(case_id, kind, passed, case.get("expected"), actual, None)
    except AgentTrustError as exc:
        actual_code = str(exc.reason)
        expected = case.get("expected")
        if "expect_error" in case:
            expected = case["expect_error"]
            return CaseResult(case_id, kind, actual_code == expected, expected, actual_code, None)
        if isinstance(expected, Mapping) and "error" in expected:
            expected_code = str(expected["error"])
            return CaseResult(
                case_id, kind, actual_code == expected_code, expected, actual_code, None
            )
        return CaseResult(case_id, kind, False, expected, None, f"{type(exc).__name__}: {exc}")
    except Exception as exc:
        return CaseResult(
            case_id, kind, False, case.get("expected"), None, f"{type(exc).__name__}: {exc}"
        )


def _dispatch(kind: str, case: Mapping[str, Any], fixtures: FixtureSet) -> Any:
    if kind == "canonical.encode":
        return canonical.dump(case["value"])
    if kind == "canonical.decode":
        return canonical.decode(case["input"])
    if kind == "canonical.reencode":
        return canonical.reencode(case["input"]).decode("utf-8")
    if kind == "canonical.is_canonical":
        return canonical.is_canonical(case["input"])
    if kind == "models.entity_hash":
        return models.entity_hash(case["value"])
    if kind == "models.credential_hash":
        return models.credential_hash(case["value"])
    if kind == "scope.covers":
        return scope.covers(_capability(case["parent"]), _capability(case["child"]))
    if kind == "scope.matches":
        return scope.concrete_matches(
            _capability(case["capability"]), case["action"], case["resource"]
        )
    if kind == "scope.subset":
        return scope.subset(_scope(case["child"]), _scope(case["parent"]))
    if kind == "scope.effective":
        return scope.effective(
            _scope(case["signed"]),
            _scope(case["registry"]) if case.get("registry") is not None else None,
            _scope(case["ceiling"]) if case.get("ceiling") is not None else None,
        ).to_dict()
    if kind == "merkle.root":
        return merkle.merkle_root(case["leaves"])
    if kind == "merkle.proof":
        steps = merkle.merkle_proof(case["leaves"], case["index"])
        return [{"side": step.side, "hash": step.hash} for step in steps]
    if kind == "merkle.verify":
        proof = [merkle.MerkleStep(step["side"], step["hash"]) for step in case["proof"]]
        return merkle.verify_proof(case["leaf"], proof, case["root"])
    if kind == "envelope.verify":
        return _verify_result(
            lambda: crypto.verify(
                case["envelope"],
                case["payload_type"],
                _trust_store(case, fixtures),
            )
        )
    if kind == "credential.verify":
        return _verify_result(
            lambda: verify.credential(
                case["envelope"],
                _trust_store(case, fixtures),
                now=case["now"],
                skew=case.get("skew", 0),
            )
        )
    if kind == "grant.verify":
        return _verify_result(
            lambda: verify.grant(
                case["envelope"],
                _trust_store(case, fixtures),
                now=case["now"],
                skew=case.get("skew", 0),
            )
        )
    if kind == "snapshot.verify":
        last_seen = case.get("last_seen")
        seen = (
            verify.SeenSnapshot(
                registry_id=last_seen["registry_id"],
                version=last_seen["version"],
                merkle_root=last_seen["merkle_root"],
            )
            if last_seen is not None
            else None
        )
        return _verify_result(
            lambda: verify.snapshot(
                case["envelope"],
                _trust_store(case, fixtures),
                now=case["now"],
                last_seen=seen,
                min_version=case.get("min_version"),
                max_age=case.get("max_age"),
                max_ttl=case.get("max_ttl"),
                require_proofs_for_partial=case.get("require_proofs_for_partial", True),
            )
        )
    if kind == "proof.verify":
        return _verify_result(
            lambda: verify.proof(
                case["envelope"],
                credential=case["credential"],
                request=case["request"],
                now=case["now"],
                skew=case.get("skew", 0),
                max_ttl=case.get("max_ttl"),
            )
        )
    if kind == "receipt.verify":
        return _verify_result(
            lambda: verify.receipt(
                case["envelope"],
                _trust_store(case, fixtures),
                now=case["now"],
                skew=case.get("skew", 0),
                max_age=case.get("max_age"),
            )
        )
    if kind == "object_state.verify":
        return _verify_result(
            lambda: verify.object_state(
                case["envelope"],
                _trust_store(case, fixtures),
                now=case["now"],
                skew=case.get("skew", 0),
            )
        )
    if kind == "attestation.verify":
        return _verify_result(
            lambda: verify.attestation(
                case["envelope"],
                _trust_store(case, fixtures),
                minimum=models.AttestationStrength(case["minimum"]),
                now=case.get("now"),
                skew=case.get("skew", 0),
            )
        )
    if kind == "trust_anchor_set.verify":
        return _verify_result(
            lambda: verify.trust_anchor_set(
                case["envelope"],
                _trust_store(case, fixtures),
                now=case["now"],
                expected_issuer=case.get("issuer"),
            )
        )
    if kind == "hardware_quote.verify":
        return _verify_result(
            lambda: verify.hardware_quote(
                case["envelope"],
                _trust_store(case, fixtures),
                minimum=case.get("minimum", "platform"),
                now=case.get("now"),
                max_age=case.get("max_age"),
                skew=case.get("skew", 0),
                definition_digest=case.get("definition_digest"),
                instance=case.get("instance"),
                nonce=case.get("nonce"),
            )
        )
    if kind == "definition.publisher_verify":
        definition = models.Definition.model_validate(case["definition"])
        store = (
            _trust_store(case, fixtures) if case.get("trust") or case.get("trust_keys") else None
        )
        return _verify_result(lambda: verify.definition_publisher(definition, store))
    if kind == "delegation.verify":
        return _verify_result(
            lambda: verify.delegation(
                models.GrantPayload.model_validate(case["child"]),
                models.GrantPayload.model_validate(case["parent"]),
                now=case.get("now"),
            )
        )
    if kind == "entity.parse":
        entity = models.parse_entity(case["value"])
        return {"kind": entity.kind, "id": entity.id}
    raise FixtureError(f"unknown case kind: {kind!r}")


def _trust_store(case: Mapping[str, Any], fixtures: FixtureSet) -> crypto.TrustStore:
    if case.get("trust_keys"):
        return crypto.TrustStore.from_public_keys(
            *case["trust_keys"],
            required_algs=case.get("required_algs"),
        )
    store = fixtures.trust_store(case.get("trust", []))
    if case.get("required_algs") is not None:
        store.require(case["required_algs"])
    return store


def _verify_result(action) -> dict[str, Any]:
    action()
    return {"ok": True}


def _matches(case: Mapping[str, Any], actual: Any) -> bool:
    if "expect_error" in case:
        return False
    if "expected" not in case:
        raise FixtureError(f"case {case['id']!r} has neither expected nor expect_error")
    return actual == case["expected"]


def _load_keys(document: Mapping[str, Any]) -> dict[str, KeyFixture]:
    raw = document.get("keys")
    if not isinstance(raw, Mapping):
        raise FixtureError("keys.json must contain a 'keys' object")
    keys: dict[str, KeyFixture] = {}
    for name, spec in raw.items():
        if not isinstance(spec, Mapping) or "seed" not in spec:
            raise FixtureError(f"key {name!r} must contain a seed")
        try:
            seed = bytes.fromhex(spec["seed"])
            pair = crypto.keypair_from_seed(seed, "ML-DSA-65")
        except (TypeError, ValueError) as exc:
            raise FixtureError(f"key {name!r} has an invalid seed: {exc}") from exc
        if spec.get("public_key") not in (None, pair.public_text):
            raise FixtureError(f"key {name!r} public_key does not match its seed")
        if spec.get("kid") not in (None, pair.kid):
            raise FixtureError(f"key {name!r} kid does not match its seed")
        keys[name] = KeyFixture(name=name, pair=pair)
    return keys


def _validate_case(case: Mapping[str, Any], path: Path) -> None:
    if not isinstance(case, Mapping):
        raise FixtureError(f"{path.name} contains a non-object case")
    for field in ("id", "kind"):
        if not isinstance(case.get(field), str):
            raise FixtureError(f"{path.name} contains a case without a string {field!r}")
    if "expected" not in case and "expect_error" not in case:
        raise FixtureError(f"case {case['id']!r} needs expected or expect_error")


def _read_json(path: Path) -> Mapping[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise FixtureError(f"cannot read {path}: {exc}") from exc
    if not isinstance(document, Mapping):
        raise FixtureError(f"{path} must contain a JSON object")
    return document


def _capability(value: Any) -> scope.Capability:
    if isinstance(value, str):
        return scope.Capability.parse(value)
    return scope.Capability.from_dict(value)


def _scope(value: Any) -> scope.Scope:
    return scope.parse_scope(value)


def iter_case_ids(fixtures: FixtureSet) -> Iterable[tuple[str, str]]:
    for case in fixtures.cases:
        yield case["id"], case["kind"]


def deny_reason(value: str) -> str:
    """Normalize a fixture deny reason through the stable enum."""

    try:
        return str(DenyReason(value))
    except ValueError:
        return value
