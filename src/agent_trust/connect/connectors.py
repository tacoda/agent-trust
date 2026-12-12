"""Object-state connectors.

A connector reads a target system and returns a raw state. The service signs the
statement. A connector failure is an error, never a clean state.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import quote

from agent_trust.connect.errors import (
    ConnectorUnavailable,
    InvalidObjectRef,
    UnknownObject,
)

STATES = {"active", "suspended", "revoked", "unknown"}


@dataclass(frozen=True)
class ConnectorResult:
    state: str
    attributes: dict[str, Any] = field(default_factory=dict)
    source: str = "connector"

    def __post_init__(self) -> None:
        if self.state not in STATES:
            raise ValueError(f"invalid object state: {self.state!r}")


class Connector(Protocol):
    def fetch(self, object_ref: str, *, now: int) -> ConnectorResult: ...


class StaticConnector:
    """A deterministic connector for tests and the local demo."""

    def __init__(
        self,
        state: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        source: str = "static",
        error: Exception | None = None,
    ) -> None:
        self.state = state
        self.attributes = dict(attributes or {})
        self.source = source
        self.error = error

    def fetch(self, object_ref: str, *, now: int) -> ConnectorResult:
        if self.error is not None:
            raise self.error
        return ConnectorResult(self.state, dict(self.attributes), self.source)


class HttpConnector:
    """A generic HTTP/JSON connector.

    ``url_template`` may use ``{object}`` (the full ref), ``{id}`` (the part
    after the first colon), and ``{scheme}``.
    """

    def __init__(
        self,
        url_template: str,
        *,
        token: str | None = None,
        state_field: str = "state",
        attributes: tuple[str, ...] = (),
        source: str = "http",
        timeout: float = 5.0,
        header_name: str = "Authorization",
        header_prefix: str = "Bearer ",
    ) -> None:
        self.url_template = url_template
        self.token = token
        self.state_field = state_field
        self.attributes = attributes
        self.source = source
        self.timeout = timeout
        self.header_name = header_name
        self.header_prefix = header_prefix

    def fetch(self, object_ref: str, *, now: int) -> ConnectorResult:
        scheme, object_id = _split_ref(object_ref)
        url = self.url_template.format(
            object=quote(object_ref, safe=""),
            id=quote(object_id, safe=""),
            scheme=quote(scheme, safe=""),
        )
        headers = {"Accept": "application/json"}
        if self.token:
            headers[self.header_name] = f"{self.header_prefix}{self.token}"
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return ConnectorResult("unknown", {"reason": "not_found"}, self.source)
            raise ConnectorUnavailable(f"HTTP {exc.code} from {url}") from exc
        except (OSError, ValueError) as exc:
            raise ConnectorUnavailable(f"cannot read {url}: {exc}") from exc
        if not isinstance(payload, Mapping) or self.state_field not in payload:
            raise ConnectorUnavailable(f"response from {url} has no {self.state_field!r} field")
        state = str(payload[self.state_field])
        if state not in STATES:
            raise ConnectorUnavailable(f"target returned unknown state {state!r}")
        attributes = {name: payload.get(name) for name in self.attributes}
        return ConnectorResult(state, attributes, self.source)


class GitHubConnector:
    """Read a repository's current state from the GitHub REST API."""

    def __init__(
        self,
        token: str | None = None,
        *,
        api_base: str = "https://api.github.com",
        timeout: float = 5.0,
    ) -> None:
        self.token = token
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout

    def fetch(self, object_ref: str, *, now: int) -> ConnectorResult:
        if not object_ref.startswith("github:"):
            raise InvalidObjectRef("GitHubConnector expects github:owner/repo")
        repository = object_ref.split(":", 1)[1]
        if repository.count("/") != 1:
            raise InvalidObjectRef("GitHub object ref must be github:owner/repo")
        url = f"{self.api_base}/repos/{repository}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "agent-trust",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return ConnectorResult("unknown", {"reason": "not_found"}, "github")
            raise ConnectorUnavailable(f"GitHub returned HTTP {exc.code}") from exc
        except (OSError, ValueError) as exc:
            raise ConnectorUnavailable(f"cannot reach GitHub: {exc}") from exc
        if not isinstance(payload, Mapping):
            raise ConnectorUnavailable("GitHub returned a non-object response")
        suspended = bool(payload.get("archived") or payload.get("disabled"))
        state = "suspended" if suspended else "active"
        owner = payload.get("owner")
        attributes = {
            "archived": bool(payload.get("archived")),
            "disabled": bool(payload.get("disabled")),
            "visibility": payload.get("visibility"),
            "default_branch": payload.get("default_branch"),
            "owner": owner.get("login") if isinstance(owner, Mapping) else None,
        }
        return ConnectorResult(state, attributes, "github")


def _split_ref(object_ref: str) -> tuple[str, str]:
    if not isinstance(object_ref, str) or ":" not in object_ref:
        raise UnknownObject(f"object ref must be scheme:rest, got {object_ref!r}")
    scheme, rest = object_ref.split(":", 1)
    if not scheme or not rest:
        raise UnknownObject(f"object ref must be scheme:rest, got {object_ref!r}")
    return scheme, rest
