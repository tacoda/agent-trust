"""Encrypted local key files.

The encrypted file format is ``agent-trust-key.v1``. It derives a key from a
passphrase with scrypt and encrypts the private key text with AES-256-GCM. This
is a development and single-user adapter; production deployments should use an
HSM, KMS, keychain, or a separate custody process.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
from collections.abc import Mapping
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from agent_trust.core import crypto

KEY_FILE_FORMAT = "agent-trust-key.v1"
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_BYTES = 16
_NONCE_BYTES = 12


def write_key_file(
    path: str | Path,
    key: crypto.KeyPair,
    *,
    passphrase: str | None = None,
) -> None:
    """Write a private key, optionally encrypted, with mode 0600."""

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = key.private_text
    if passphrase:
        salt = os.urandom(_SALT_BYTES)
        nonce = os.urandom(_NONCE_BYTES)
        derived = _derive(passphrase, salt)
        ciphertext = AESGCM(derived).encrypt(
            nonce,
            text.encode("utf-8"),
            KEY_FILE_FORMAT.encode("ascii"),
        )
        document = {
            "format": KEY_FILE_FORMAT,
            "kdf": "scrypt",
            "salt": _b64u(salt),
            "nonce": _b64u(nonce),
            "ciphertext": _b64u(ciphertext),
        }
        target.write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    else:
        target.write_text(text + "\n", encoding="utf-8")
    _chmod(target)


def read_key_file(path: str | Path, *, passphrase: str | None = None) -> crypto.KeyPair:
    """Read a plaintext or encrypted private key file."""

    target = Path(path)
    raw = target.read_text(encoding="utf-8")
    stripped = raw.lstrip()
    if not stripped.startswith("{"):
        return crypto.keypair_from_private_text(raw.strip())
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid encrypted key file: {exc}") from exc
    if not isinstance(document, Mapping) or document.get("format") != KEY_FILE_FORMAT:
        raise ValueError("unsupported key file format")
    if not passphrase:
        raise ValueError("encrypted key file needs a passphrase")
    try:
        salt = _unb64u(str(document["salt"]))
        nonce = _unb64u(str(document["nonce"]))
        ciphertext = _unb64u(str(document["ciphertext"]))
    except KeyError as exc:
        raise ValueError(f"encrypted key file is missing {exc.args[0]!r}") from exc
    derived = _derive(passphrase, salt)
    try:
        plaintext = AESGCM(derived).decrypt(
            nonce,
            ciphertext,
            KEY_FILE_FORMAT.encode("ascii"),
        )
    except Exception as exc:
        raise ValueError("cannot decrypt key file; wrong passphrase or corrupt file") from exc
    return crypto.keypair_from_private_text(plaintext.decode("utf-8"))


def is_encrypted(path: str | Path) -> bool:
    raw = Path(path).read_text(encoding="utf-8").lstrip()
    return raw.startswith("{")


def _derive(passphrase: str, salt: bytes) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("passphrase must be a non-empty string")
    return Scrypt(
        salt=salt,
        length=32,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
    ).derive(passphrase.encode("utf-8"))


def _b64u(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unb64u(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _chmod(path: Path) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
