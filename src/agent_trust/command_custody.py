"""Command-backed key custody.

This adapter delegates signing to an external process, such as a PKCS#11 helper,
a cloud KMS CLI, or a hardware-backed signer. The command reads the signed bytes
from stdin and writes the unpadded base64url signature to stdout.

The adapter verifies the returned signature against the declared public key
before returning it, so a misconfigured command cannot silently sign with the
wrong key.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence

from agent_trust.core import crypto


class CommandCustody:
    """Sign through an external command configured by the deployment."""

    def __init__(
        self,
        *,
        public_text: str,
        command: Sequence[str],
        timeout: float = 30.0,
    ) -> None:
        self.public = crypto.decode_public_key(public_text)
        self.command = tuple(command)
        if not self.command:
            raise ValueError("custody command must not be empty")
        self.timeout = timeout

    @property
    def alg(self) -> str:
        return self.public.alg

    @property
    def public_text(self) -> str:
        return self.public.text

    @property
    def kid(self) -> str:
        return self.public.kid

    def sign(self, message: bytes) -> bytes:
        try:
            completed = subprocess.run(
                self.command,
                input=message,
                capture_output=True,
                check=False,
                timeout=self.timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"custody command failed: {exc}") from exc
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"custody command exited {completed.returncode}: {detail[:200]}")
        try:
            signature = crypto.b64u_decode(completed.stdout.decode("ascii").strip())
        except Exception as exc:
            raise RuntimeError("custody command returned an invalid signature") from exc
        try:
            self.public.verify(signature, message)
        except Exception as exc:
            raise RuntimeError("custody command signed with the wrong key") from exc
        return signature
