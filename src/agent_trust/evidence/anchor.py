"""External anchors for signed evidence checkpoints.

A local checkpoint can detect truncation only if the verifier has an independent
copy. These adapters publish a checkpoint to a file or an external command. The
deployment remains responsible for durable, append-only storage.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from agent_trust.core import canonical
from agent_trust.evidence.errors import EvidenceError


class CheckpointAnchor(Protocol):
    def publish(self, checkpoint: Mapping[str, Any]) -> None: ...

    def latest(self) -> dict[str, Any] | None: ...


class FileCheckpointAnchor:
    """Append checkpoints to a JSONL file and read the last one."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def publish(self, checkpoint: Mapping[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(canonical.encode(checkpoint).decode("utf-8") + "\n")

    def latest(self) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        last = None
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = line
        if last is None:
            return None
        try:
            value = json.loads(last)
        except json.JSONDecodeError as exc:
            raise EvidenceError("anchor file contains invalid JSON") from exc
        if not isinstance(value, dict):
            raise EvidenceError("anchor file entry is not an object")
        return value


class CommandCheckpointAnchor:
    """Publish a checkpoint through an external command."""

    def __init__(self, command: Sequence[str], *, timeout: float = 30.0) -> None:
        self.command = tuple(command)
        if not self.command:
            raise ValueError("anchor command must not be empty")
        self.timeout = timeout

    def publish(self, checkpoint: Mapping[str, Any]) -> None:
        try:
            completed = subprocess.run(
                self.command,
                input=canonical.encode(checkpoint),
                capture_output=True,
                check=False,
                timeout=self.timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EvidenceError(f"checkpoint anchor command failed: {exc}") from exc
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", errors="replace").strip()
            raise EvidenceError(
                f"checkpoint anchor command exited {completed.returncode}: {detail[:200]}"
            )

    def latest(self) -> dict[str, Any] | None:
        return None
