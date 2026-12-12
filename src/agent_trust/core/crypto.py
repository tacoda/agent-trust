"""Signing, key encodings, trust stores, and the Agent Trust envelope.

Supported signing algorithms
----------------------------
* ``ML-DSA-65`` (FIPS 204, NIST category 3) — default
* ``ML-DSA-87`` (FIPS 204, NIST category 5)

``Ed25519`` is supported for **legacy verification** only. New credentials,
grants, proofs, snapshots, receipts, attestation evidence, and object-state
statements must use ML-DSA-65 or ML-DSA-87.

A single key produces an ``agent-trust.v1`` envelope::

    {"payload": {...}, "sig": {"alg": "ML-DSA-65", "kid": "...", "value": "..."}}
"""

from __future__ import annotations

import base64
import copy
import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover - older cryptography releases
    mldsa = None  # type: ignore[assignment]

from agent_trust.core import canonical
from agent_trust.core.errors import (
    AlgorithmError,
    EnvelopeError,
    InvalidSignatureError,
    PayloadTypeError,
    UnsupportedCriticalExtensionError,
    UntrustedKeyError,
)
from agent_trust.core.version import ENVELOPE_VERSION

ALGORITHM = "Ed25519"  # backward-compatible alias
PUBLIC_PREFIX = "ed25519:"
SECRET_PREFIX = "ed25519-secret:"
RAW_KEY_LENGTH = 32
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_PAYLOAD_TYPE_RE = re.compile(r"^[a-z][a-z0-9._-]*$")

PQ_ALGS = frozenset({"ML-DSA-65", "ML-DSA-87"})
LEGACY_VERIFICATION_ALGS = frozenset({"Ed25519"})
SUPPORTED_ALGS = PQ_ALGS | LEGACY_VERIFICATION_ALGS


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not _B64U_RE.fullmatch(text):
        raise EnvelopeError("expected unpadded base64url")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise EnvelopeError("invalid base64url value") from exc


@dataclass(frozen=True)
class _AlgSpec:
    name: str
    prefix: str
    secret_prefix: str
    generate: Any
    from_seed: Any
    private_raw: Any
    public_raw: Any
    sign: Any
    verify: Any


def _ed25519_private_raw(key: ed25519.Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _ed25519_public_raw(key: ed25519.Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


ALG_SPECS: dict[str, _AlgSpec] = {
    "Ed25519": _AlgSpec(
        name="Ed25519",
        prefix="ed25519",
        secret_prefix="ed25519-secret",
        generate=ed25519.Ed25519PrivateKey.generate,
        from_seed=ed25519.Ed25519PrivateKey.from_private_bytes,
        private_raw=_ed25519_private_raw,
        public_raw=_ed25519_public_raw,
        sign=lambda key, message: key.sign(message),
        verify=lambda key, signature, message: key.verify(signature, message),
    )
}

if mldsa is not None:
    ALG_SPECS["ML-DSA-65"] = _AlgSpec(
        name="ML-DSA-65",
        prefix="ml-dsa-65",
        secret_prefix="ml-dsa-65-secret",
        generate=mldsa.MLDSA65PrivateKey.generate,
        from_seed=mldsa.MLDSA65PrivateKey.from_seed_bytes,
        private_raw=lambda key: key.private_bytes_raw(),
        public_raw=lambda key: key.public_bytes_raw(),
        sign=lambda key, message: key.sign(message),
        verify=lambda key, signature, message: key.verify(signature, message),
    )
    ALG_SPECS["ML-DSA-87"] = _AlgSpec(
        name="ML-DSA-87",
        prefix="ml-dsa-87",
        secret_prefix="ml-dsa-87-secret",
        generate=mldsa.MLDSA87PrivateKey.generate,
        from_seed=mldsa.MLDSA87PrivateKey.from_seed_bytes,
        private_raw=lambda key: key.private_bytes_raw(),
        public_raw=lambda key: key.public_bytes_raw(),
        sign=lambda key, message: key.sign(message),
        verify=lambda key, signature, message: key.verify(signature, message),
    )

PREFIX_TO_ALG = {spec.prefix: name for name, spec in ALG_SPECS.items()}
SECRET_PREFIX_TO_ALG = {spec.secret_prefix: name for name, spec in ALG_SPECS.items()}


def _alg_from_private(private: Any) -> str:
    if isinstance(private, ed25519.Ed25519PrivateKey):
        return "Ed25519"
    if mldsa is not None and isinstance(private, mldsa.MLDSA65PrivateKey):
        return "ML-DSA-65"
    if mldsa is not None and isinstance(private, mldsa.MLDSA87PrivateKey):
        return "ML-DSA-87"
    raise AlgorithmError(f"unsupported private key type: {type(private).__name__}")


def _alg_from_public(public: Any) -> str:
    if isinstance(public, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if mldsa is not None and isinstance(public, mldsa.MLDSA65PublicKey):
        return "ML-DSA-65"
    if mldsa is not None and isinstance(public, mldsa.MLDSA87PublicKey):
        return "ML-DSA-87"
    raise AlgorithmError(f"unsupported public key type: {type(public).__name__}")


@dataclass(frozen=True)
class PublicKey:
    alg: str
    key: Any
    raw: bytes

    def __post_init__(self) -> None:
        if self.alg not in ALG_SPECS:
            raise AlgorithmError(f"unsupported algorithm: {self.alg!r}")
        if self.alg == "Ed25519" and len(self.raw) != 32:
            raise ValueError("Ed25519 public key must be 32 raw bytes")

    @property
    def prefix(self) -> str:
        return ALG_SPECS[self.alg].prefix

    @property
    def text(self) -> str:
        return f"{self.prefix}:{b64u_encode(self.raw)}"

    @property
    def kid(self) -> str:
        return f"{self.prefix}:{b64u_encode(hashlib.sha256(self.raw).digest())}"

    def verify(self, signature: bytes, message: bytes) -> None:
        try:
            ALG_SPECS[self.alg].verify(self.key, signature, message)
        except InvalidSignature as exc:
            raise InvalidSignatureError("signature does not verify") from exc


@dataclass(frozen=True)
class KeyPair:
    private: Any
    public: Any
    alg: str = ""
    _public_raw: bytes = field(init=False, repr=False)
    _private_raw: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        alg = self.alg or _alg_from_private(self.private)
        if alg not in ALG_SPECS:
            raise AlgorithmError(f"unsupported algorithm: {alg!r}")
        if _alg_from_private(self.private) != alg:
            raise ValueError("private key type does not match algorithm")
        if _alg_from_public(self.public) != alg:
            raise ValueError("public key type does not match algorithm")
        spec = ALG_SPECS[alg]
        public_raw = spec.public_raw(self.public)
        derived_public_raw = spec.public_raw(self.private.public_key())
        if public_raw != derived_public_raw:
            raise ValueError("public key does not match the private key")
        object.__setattr__(self, "alg", alg)
        object.__setattr__(self, "_public_raw", public_raw)
        object.__setattr__(self, "_private_raw", spec.private_raw(self.private))

    @property
    def public_raw(self) -> bytes:
        return self._public_raw

    @property
    def private_raw(self) -> bytes:
        return self._private_raw

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self.alg, self.public, self._public_raw)

    @property
    def public_text(self) -> str:
        return self.public_key.text

    @property
    def private_text(self) -> str:
        spec = ALG_SPECS[self.alg]
        return f"{spec.secret_prefix}:{b64u_encode(self._private_raw)}"

    @property
    def kid(self) -> str:
        return self.public_key.kid

    def sign(self, message: bytes) -> bytes:
        return ALG_SPECS[self.alg].sign(self.private, message)


def generate_keypair(alg: str = "ML-DSA-65") -> KeyPair:
    if alg not in ALG_SPECS:
        raise AlgorithmError(f"unsupported algorithm: {alg!r}")
    return keypair_from_private(ALG_SPECS[alg].generate())


def keypair_from_seed(seed: bytes, alg: str = "ML-DSA-65") -> KeyPair:
    spec = ALG_SPECS.get(alg)
    if spec is None:
        raise AlgorithmError(f"unsupported algorithm: {alg!r}")
    if spec.from_seed is None:
        raise AlgorithmError(f"{alg} cannot be derived from a seed")
    if not isinstance(seed, bytes):
        raise TypeError("seed must be bytes")
    return keypair_from_private(spec.from_seed(seed))


def keypair_from_private(private: Any) -> KeyPair:
    return KeyPair(private=private, public=private.public_key(), alg=_alg_from_private(private))


def keypair_from_private_text(text: str) -> KeyPair:
    return keypair_from_private(decode_private_key(text))


def private_key_text(private: KeyPair | Any) -> str:
    if isinstance(private, KeyPair):
        return private.private_text
    return keypair_from_private(private).private_text


def public_key_text(public: Any) -> str:
    if isinstance(public, KeyPair):
        return public.public_text
    if isinstance(public, PublicKey):
        return public.text
    if isinstance(public, str):
        return decode_public_key(public).text
    if isinstance(public, bytes):
        return PublicKey("Ed25519", ed25519.Ed25519PublicKey.from_public_bytes(public), public).text
    return _public_from_underlying(public).text


def key_id(public: Any) -> str:
    if isinstance(public, (KeyPair, PublicKey)):
        return public.kid
    if isinstance(public, str):
        return decode_public_key(public).kid
    if isinstance(public, bytes):
        return PublicKey("Ed25519", ed25519.Ed25519PublicKey.from_public_bytes(public), public).kid
    return _public_from_underlying(public).kid


def decode_public_key(text: str | Any) -> PublicKey:
    if isinstance(text, KeyPair):
        return text.public_key
    if isinstance(text, PublicKey):
        return text
    if not isinstance(text, str):
        return _public_from_underlying(text)
    for prefix, alg in PREFIX_TO_ALG.items():
        if text.startswith(prefix + ":"):
            raw = b64u_decode(text[len(prefix) + 1 :])
            if not raw:
                raise ValueError("public key is empty")
            if alg == "Ed25519":
                if len(raw) != 32:
                    raise ValueError("Ed25519 public key must be 32 raw bytes")
                key = ed25519.Ed25519PublicKey.from_public_bytes(raw)
            elif mldsa is None:
                raise AlgorithmError("ML-DSA is not available in this cryptography build")
            elif alg == "ML-DSA-65":
                key = mldsa.MLDSA65PublicKey.from_public_bytes(raw)
            elif alg == "ML-DSA-87":
                key = mldsa.MLDSA87PublicKey.from_public_bytes(raw)
            else:
                raise AlgorithmError(f"unsupported algorithm: {alg!r}")
            return PublicKey(alg, key, raw)
    raise ValueError(f"unknown public key encoding: {text[:24]!r}")


def decode_private_key(text: str | Any) -> Any:
    if not isinstance(text, str):
        return text
    for secret_prefix, alg in SECRET_PREFIX_TO_ALG.items():
        if text.startswith(secret_prefix + ":"):
            raw = b64u_decode(text[len(secret_prefix) + 1 :])
            if alg == "Ed25519":
                if len(raw) != 32:
                    raise ValueError("Ed25519 private key must be 32 raw bytes")
                return ed25519.Ed25519PrivateKey.from_private_bytes(raw)
            if mldsa is None:
                raise AlgorithmError("ML-DSA is not available in this cryptography build")
            if alg == "ML-DSA-65":
                return mldsa.MLDSA65PrivateKey.from_seed_bytes(raw)
            if alg == "ML-DSA-87":
                return mldsa.MLDSA87PrivateKey.from_seed_bytes(raw)
    raise ValueError("unknown private key encoding")


class TrustStore:
    def __init__(
        self,
        keys: Mapping[str, PublicKey | str] | None = None,
        *,
        required_algs: Iterable[str] | None = None,
    ) -> None:
        self._keys: dict[str, PublicKey] = {}
        self.required_algs: frozenset[str] | None = (
            None if required_algs is None else frozenset(required_algs)
        )
        for kid, key in (keys or {}).items():
            self.add(kid, key)

    def add(self, kid: str, key: PublicKey | str) -> TrustStore:
        public = decode_public_key(key) if isinstance(key, str) else key
        if not isinstance(public, PublicKey):
            raise ValueError("add() expects a single public key")
        if kid != public.kid:
            raise ValueError("key id does not match the public key")
        self._keys[kid] = public
        return self

    def add_public_key(self, key: PublicKey | KeyPair | str) -> str:
        public = decode_public_key(key) if not isinstance(key, PublicKey) else key
        self._keys[public.kid] = public
        return public.kid

    def get(self, kid: str) -> PublicKey | None:
        return self._keys.get(kid)

    def __contains__(self, kid: object) -> bool:
        return kid in self._keys

    def __len__(self) -> int:
        return len(self._keys)

    @property
    def kids(self) -> tuple[str, ...]:
        return tuple(sorted(self._keys))

    def require(self, algs: Iterable[str]) -> TrustStore:
        self.required_algs = frozenset(algs)
        return self

    @classmethod
    def from_public_key(cls, key: Any) -> TrustStore:
        public = decode_public_key(key)
        store = cls(required_algs={public.alg})
        store.add_public_key(public)
        return store

    @classmethod
    def from_public_keys(
        cls,
        *keys: Any,
        required_algs: Iterable[str] | None = None,
    ) -> TrustStore:
        store = cls(required_algs=required_algs)
        publics = [decode_public_key(key) for key in keys]
        for public in publics:
            store.add_public_key(public)
        if required_algs is None and len(publics) == 1:
            store.required_algs = frozenset({publics[0].alg})
        return store


def signed_bytes(payload: Mapping[str, Any], payload_type: str) -> bytes:
    _check_payload_type(payload_type)
    if not isinstance(payload, Mapping):
        raise EnvelopeError("payload must be a JSON object")
    return (
        ENVELOPE_VERSION.encode("utf-8")
        + b"."
        + payload_type.encode("utf-8")
        + b"\x00"
        + canonical.encode(dict(payload))
    )


def sign(
    payload: Mapping[str, Any],
    payload_type: str,
    signer: KeyPair | Any | str,
    *,
    kid: str | None = None,
) -> dict[str, Any]:
    pair = _coerce_keypair(signer)
    _check_payload_type(payload_type)
    if not isinstance(payload, Mapping):
        raise EnvelopeError("payload must be a JSON object")
    if payload.get("type") != payload_type:
        raise PayloadTypeError("payload type field does not match the requested type")
    if kid is not None and kid != pair.kid:
        raise EnvelopeError("kid does not match the signer")
    signature = pair.sign(signed_bytes(payload, payload_type))
    return {
        "payload": copy.deepcopy(dict(payload)),
        "sig": {
            "alg": pair.alg,
            "kid": pair.kid,
            "value": b64u_encode(signature),
        },
    }


def verify(
    envelope: Mapping[str, Any],
    payload_type: str,
    trust_store: TrustStore | Mapping[str, Any],
    *,
    required_algs: Iterable[str] | None = None,
) -> dict[str, Any]:
    _check_payload_type(payload_type)
    store = trust_store if isinstance(trust_store, TrustStore) else TrustStore(trust_store)
    required = frozenset(required_algs) if required_algs is not None else store.required_algs
    if not isinstance(envelope, Mapping):
        raise EnvelopeError("envelope must be a JSON object")
    if set(envelope) != {"payload", "sig"}:
        raise EnvelopeError("envelope must contain exactly 'payload' and 'sig'")
    payload = envelope["payload"]
    if not isinstance(payload, Mapping):
        raise EnvelopeError("payload must be a JSON object")
    if payload.get("type") != payload_type:
        raise PayloadTypeError("payload type field does not match the requested type")

    sig = envelope["sig"]
    if not isinstance(sig, Mapping):
        raise EnvelopeError("sig must be a JSON object")
    unknown = set(sig) - {"alg", "kid", "value", "crit"}
    if unknown:
        raise EnvelopeError(f"unknown signature fields: {sorted(unknown)}")
    for name in ("alg", "kid", "value"):
        if not isinstance(sig.get(name), str):
            raise EnvelopeError(f"sig.{name} must be a string")
    alg = sig["alg"]
    if alg not in ALG_SPECS:
        raise AlgorithmError(f"unsupported algorithm: {alg!r}")
    if required is not None and alg not in required:
        raise AlgorithmError(f"algorithm {alg!r} is not allowed by policy")
    crit = sig.get("crit")
    if crit is not None:
        if not isinstance(crit, list) or any(not isinstance(item, str) for item in crit):
            raise EnvelopeError("sig.crit must be a list of strings")
        if crit:
            raise UnsupportedCriticalExtensionError("critical extensions are not supported in v0.2")

    key = store.get(sig["kid"])
    if key is None:
        raise UntrustedKeyError(f"no trusted key for kid {sig['kid']!r}")
    if key.alg != alg:
        raise UntrustedKeyError("key id does not match the signature algorithm")
    key.verify(b64u_decode(sig["value"]), signed_bytes(payload, payload_type))
    return copy.deepcopy(dict(payload))


def _coerce_keypair(signer: Any) -> KeyPair:
    if isinstance(signer, KeyPair):
        return signer
    if isinstance(signer, str):
        return keypair_from_private_text(signer)
    return keypair_from_private(signer)


def _public_from_underlying(public: Any) -> PublicKey:
    alg = _alg_from_public(public)
    spec = ALG_SPECS[alg]
    return PublicKey(alg, public, spec.public_raw(public))


def _check_payload_type(payload_type: str) -> None:
    if not isinstance(payload_type, str) or not _PAYLOAD_TYPE_RE.fullmatch(payload_type):
        raise EnvelopeError("payload type must match ^[a-z][a-z0-9._-]*$")


# Familiar aliases.
serialize_private_key = private_key_text
serialize_public_key = public_key_text
