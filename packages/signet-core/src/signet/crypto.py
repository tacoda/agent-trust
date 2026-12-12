r"""Ed25519 signing, key encoding, trust stores, and the Signet envelope.

The signed bytes are::

    b"signet.v1." + payload_type + b"\x00" + SCJ(payload)

The envelope is::

    {"payload": {...}, "sig": {"alg": "Ed25519", "kid": "ed25519:...", "value": "..."}}

Key encodings use base64url without padding:

* public key: ``ed25519:<base64url(32 raw bytes)>``
* private key: ``ed25519-secret:<base64url(32-byte RFC 8032 seed)>``
* key id: ``ed25519:<base64url(sha256(32 raw public bytes))>``

The public-key and key-id strings have the same shape. Context decides which is
which: an envelope ``kid`` is a key id; a credential ``key`` field is a public
key. Callers should not guess.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from signet import canonical
from signet.errors import (
    AlgorithmError,
    EnvelopeError,
    InvalidSignatureError,
    PayloadTypeError,
    UnsupportedCriticalExtensionError,
    UntrustedKeyError,
)
from signet.version import ENVELOPE_VERSION

ALGORITHM = "Ed25519"
PUBLIC_PREFIX = "ed25519:"
SECRET_PREFIX = "ed25519-secret:"
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_PAYLOAD_TYPE_RE = re.compile(r"^[a-z][a-z0-9._-]*$")
RAW_KEY_LENGTH = 32


def b64u_encode(data: bytes) -> str:
    """Encode bytes as base64url without padding."""

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Decode unpadded base64url, rejecting padding and foreign characters."""

    if not isinstance(text, str) or not _B64U_RE.fullmatch(text):
        raise EnvelopeError("expected unpadded base64url")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise EnvelopeError("invalid base64url value") from exc


@dataclass(frozen=True)
class KeyPair:
    """An Ed25519 private key and its matching public key."""

    private: Ed25519PrivateKey
    public: Ed25519PublicKey
    _public_raw: bytes = field(init=False, repr=False)
    _private_raw: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        private_raw = self.private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_raw = self.public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        derived = self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if public_raw != derived:
            raise ValueError("public key does not match the private key")
        object.__setattr__(self, "_public_raw", public_raw)
        object.__setattr__(self, "_private_raw", private_raw)

    @property
    def public_raw(self) -> bytes:
        return self._public_raw

    @property
    def private_raw(self) -> bytes:
        return self._private_raw

    @property
    def public_text(self) -> str:
        return public_key_text(self.public)

    @property
    def private_text(self) -> str:
        return private_key_text(self.private)

    @property
    def kid(self) -> str:
        return key_id(self.public)


def generate_keypair() -> KeyPair:
    """Generate a fresh Ed25519 key pair."""

    return keypair_from_private(Ed25519PrivateKey.generate())


def keypair_from_seed(seed: bytes) -> KeyPair:
    """Build a key pair from a 32-byte RFC 8032 seed. Test use only."""

    if not isinstance(seed, bytes) or len(seed) != RAW_KEY_LENGTH:
        raise ValueError(f"seed must be {RAW_KEY_LENGTH} bytes")
    return keypair_from_private(Ed25519PrivateKey.from_private_bytes(seed))


def keypair_from_private(private: Ed25519PrivateKey) -> KeyPair:
    return KeyPair(private=private, public=private.public_key())


def keypair_from_private_text(text: str) -> KeyPair:
    return keypair_from_private(decode_private_key(text))


def private_key_text(private: Ed25519PrivateKey | KeyPair) -> str:
    private = _coerce_private(private)
    raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return SECRET_PREFIX + b64u_encode(raw)


def public_key_text(public: Ed25519PublicKey | KeyPair | bytes) -> str:
    raw = _coerce_public_raw(public)
    return PUBLIC_PREFIX + b64u_encode(raw)


def key_id(public: Ed25519PublicKey | KeyPair | str | bytes) -> str:
    """Return ``ed25519:<base64url(sha256(raw public key))>``."""

    raw = _coerce_public_raw(public)
    return PUBLIC_PREFIX + b64u_encode(hashlib.sha256(raw).digest())


def decode_public_key(text: str | Ed25519PublicKey) -> Ed25519PublicKey:
    if isinstance(text, Ed25519PublicKey):
        return text
    if not isinstance(text, str) or not text.startswith(PUBLIC_PREFIX):
        raise ValueError(f"expected a public key with prefix {PUBLIC_PREFIX!r}")
    raw = b64u_decode(text[len(PUBLIC_PREFIX) :])
    if len(raw) != RAW_KEY_LENGTH:
        raise ValueError(f"public key must be {RAW_KEY_LENGTH} raw bytes")
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise ValueError("invalid Ed25519 public key") from exc


def decode_private_key(text: str | Ed25519PrivateKey) -> Ed25519PrivateKey:
    if isinstance(text, Ed25519PrivateKey):
        return text
    if not isinstance(text, str) or not text.startswith(SECRET_PREFIX):
        raise ValueError(f"expected a private key with prefix {SECRET_PREFIX!r}")
    raw = b64u_decode(text[len(SECRET_PREFIX) :])
    if len(raw) != RAW_KEY_LENGTH:
        raise ValueError(f"private key seed must be {RAW_KEY_LENGTH} raw bytes")
    try:
        return Ed25519PrivateKey.from_private_bytes(raw)
    except ValueError as exc:
        raise ValueError("invalid Ed25519 private key") from exc


class TrustStore:
    """A set of trusted public keys addressed by key id."""

    def __init__(self, keys: Mapping[str, Ed25519PublicKey | str] | None = None) -> None:
        self._keys: dict[str, Ed25519PublicKey] = {}
        for kid, key in (keys or {}).items():
            self.add(kid, key)

    def add(self, kid: str, key: Ed25519PublicKey | str) -> TrustStore:
        public = decode_public_key(key)
        expected = key_id(public)
        if kid != expected:
            raise ValueError("key id does not match the public key")
        self._keys[kid] = public
        return self

    def add_public_key(self, key: Ed25519PublicKey | str) -> str:
        public = decode_public_key(key)
        kid = key_id(public)
        self._keys[kid] = public
        return kid

    def get(self, kid: str) -> Ed25519PublicKey | None:
        return self._keys.get(kid)

    def __contains__(self, kid: object) -> bool:
        return kid in self._keys

    def __len__(self) -> int:
        return len(self._keys)

    @property
    def kids(self) -> tuple[str, ...]:
        return tuple(sorted(self._keys))

    @classmethod
    def from_public_keys(cls, *keys: Ed25519PublicKey | str) -> TrustStore:
        store = cls()
        for key in keys:
            store.add_public_key(key)
        return store


def signed_bytes(payload: Mapping[str, Any], payload_type: str) -> bytes:
    """Return the exact bytes covered by an envelope signature."""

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
    signer: KeyPair | Ed25519PrivateKey | str,
    *,
    kid: str | None = None,
) -> dict[str, Any]:
    """Sign ``payload`` and return an envelope."""

    pair = _coerce_keypair(signer)
    _check_payload_type(payload_type)
    if not isinstance(payload, Mapping):
        raise EnvelopeError("payload must be a JSON object")
    if payload.get("type") != payload_type:
        raise PayloadTypeError("payload type field does not match the requested type")
    derived = key_id(pair.public)
    if kid is not None and kid != derived:
        raise EnvelopeError("kid does not match the signer")
    signature = pair.private.sign(signed_bytes(payload, payload_type))
    return {
        "payload": copy.deepcopy(dict(payload)),
        "sig": {"alg": ALGORITHM, "kid": derived, "value": b64u_encode(signature)},
    }


def verify(
    envelope: Mapping[str, Any],
    payload_type: str,
    trust_store: TrustStore | Mapping[str, Ed25519PublicKey | str],
) -> dict[str, Any]:
    """Verify an envelope and return its payload.

    The payload's ``type`` field must equal ``payload_type``. Unknown algorithms
    and non-empty critical-extension lists are rejected.
    """

    _check_payload_type(payload_type)
    store = trust_store if isinstance(trust_store, TrustStore) else TrustStore(trust_store)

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
        raise EnvelopeError(f"unknown envelope signature fields: {sorted(unknown)}")
    for name in ("alg", "kid", "value"):
        if not isinstance(sig.get(name), str):
            raise EnvelopeError(f"sig.{name} must be a string")

    if sig["alg"] != ALGORITHM:
        raise AlgorithmError(f"unsupported algorithm: {sig['alg']!r}")

    crit = sig.get("crit")
    if crit is not None:
        if not isinstance(crit, list) or any(not isinstance(item, str) for item in crit):
            raise EnvelopeError("sig.crit must be a list of strings")
        if crit:
            raise UnsupportedCriticalExtensionError("critical extensions are not supported in v0.1")

    key = store.get(sig["kid"])
    if key is None:
        raise UntrustedKeyError(f"no trusted key for kid {sig['kid']!r}")

    signature = b64u_decode(sig["value"])
    try:
        key.verify(signature, signed_bytes(payload, payload_type))
    except InvalidSignature as exc:
        raise InvalidSignatureError("signature does not verify") from exc

    return copy.deepcopy(dict(payload))


def _coerce_keypair(signer: KeyPair | Ed25519PrivateKey | str) -> KeyPair:
    if isinstance(signer, KeyPair):
        return signer
    if isinstance(signer, Ed25519PrivateKey):
        return keypair_from_private(signer)
    if isinstance(signer, str):
        return keypair_from_private_text(signer)
    raise TypeError("signer must be a KeyPair, an Ed25519PrivateKey, or a private key string")


def _coerce_private(private: Ed25519PrivateKey | KeyPair) -> Ed25519PrivateKey:
    if isinstance(private, KeyPair):
        return private.private
    if isinstance(private, Ed25519PrivateKey):
        return private
    raise TypeError("expected an Ed25519PrivateKey or KeyPair")


def _coerce_public_raw(public: Ed25519PublicKey | KeyPair | str | bytes) -> bytes:
    if isinstance(public, KeyPair):
        return public.public_raw
    if isinstance(public, bytes):
        if len(public) != RAW_KEY_LENGTH:
            raise ValueError(f"public key must be {RAW_KEY_LENGTH} raw bytes")
        return public
    if isinstance(public, str):
        return decode_public_key(public).public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    if isinstance(public, Ed25519PublicKey):
        return public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    raise TypeError("expected an Ed25519PublicKey, KeyPair, public key string, or raw bytes")


def _check_payload_type(payload_type: str) -> None:
    if not isinstance(payload_type, str) or not _PAYLOAD_TYPE_RE.fullmatch(payload_type):
        raise EnvelopeError("payload type must match ^[a-z][a-z0-9._-]*$")


# Re-export the private-key serializer name used by some callers.
serialize_private_key = private_key_text
serialize_public_key = public_key_text
