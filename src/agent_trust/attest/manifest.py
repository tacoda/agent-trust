"""Definition manifest.

The manifest is a convention for the artifact a launcher measures: model,
prompt, tools, configuration, and charter. The digest, not the manifest, travels
in the evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agent_trust.core import hashing


@dataclass(frozen=True)
class DefinitionManifest:
    """The behavior-determining artifact of one agent definition."""

    model: str
    prompt: str
    tools: tuple[str, ...] = ()
    config: dict[str, Any] = field(default_factory=dict)
    charter: str | None = None
    harness: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.model, str) or not self.model:
            raise ValueError("model must be a non-empty string")
        if not isinstance(self.prompt, str):
            raise ValueError("prompt must be a string")
        object.__setattr__(self, "tools", tuple(self.tools))
        object.__setattr__(self, "config", dict(self.config))

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "model": self.model,
            "prompt": self.prompt,
            "tools": list(self.tools),
            "config": dict(self.config),
        }
        if self.charter is not None:
            value["charter"] = self.charter
        if self.harness is not None:
            value["harness"] = self.harness
        return value

    def digest(self) -> str:
        return hashing.canonical_digest(self.to_dict())

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> DefinitionManifest:
        return cls(
            model=value["model"],
            prompt=value["prompt"],
            tools=tuple(value.get("tools", ())),
            config=dict(value.get("config", {})),
            charter=value.get("charter"),
            harness=value.get("harness"),
        )
