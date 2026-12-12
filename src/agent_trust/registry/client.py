"""A client for the registry Unix-socket adapter.

The client implements the same ``snapshot`` and ``register`` surface the
authority needs, plus the operator helpers used by the CLI.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from agent_trust.registry.errors import RegistryClientError

KIND_PATHS = {
    "principal": "/v1/principals",
    "account": "/v1/accounts",
    "definition": "/v1/definitions",
    "instance": "/v1/instances",
    "grant": "/v1/grants",
}


class UnixHTTPConnection(http.client.HTTPConnection):
    """An HTTP connection over a Unix domain socket."""

    def __init__(self, socket_path: str | Path, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


class RegistryClient:
    """A thin JSON client for a remote Agent Trust registry."""

    def __init__(self, socket_path: str | Path, *, timeout: float = 5.0) -> None:
        self.socket_path = str(socket_path)
        self.timeout = timeout

    def close(self) -> None:
        return

    def __repr__(self) -> str:
        return f"RegistryClient(socket={self.socket_path!r})"

    # -- reads ---------------------------------------------------------

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def ready(self) -> dict[str, Any]:
        return self._request("GET", "/ready")

    def well_known(self) -> dict[str, Any]:
        return self._request("GET", "/.well-known/agent-trust")

    def snapshot(
        self,
        ids: Sequence[str] | None = None,
        *,
        now: int,
        min_version: int | None = None,
    ) -> dict[str, Any]:
        query: dict[str, Any] = {"now": now}
        if ids is not None:
            query["ids"] = ",".join(sorted(set(ids)))
        if min_version is not None:
            query["min_version"] = min_version
        document = self._request("GET", "/v1/snapshot", query=query)
        return document["snapshot"]

    def get(self, entity_id: str) -> dict[str, Any]:
        document = self._request("GET", f"/v1/entities/{quote(entity_id, safe='')}")
        return document["entity"]

    def list(self, kind: str | None = None) -> list[dict[str, Any]]:
        query = {} if kind is None else {"kind": kind}
        document = self._request("GET", "/v1/entities", query=query)
        return document["entities"]

    def events(self, since: int = 0) -> list[dict[str, Any]]:
        document = self._request("GET", "/v1/events", query={"since": since})
        return document["events"]

    # -- writes --------------------------------------------------------

    def register(
        self,
        payload: Mapping[str, Any],
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        kind = payload.get("kind")
        path = KIND_PATHS.get(kind) if isinstance(kind, str) else None
        if path is None:
            raise RegistryClientError("invalid_request", f"unknown entity kind: {kind!r}")
        headers = {"X-Agent-Trust-Actor": actor}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        document = self._request(
            "POST",
            path,
            body=dict(payload),
            query={"now": now},
            headers=headers,
        )
        return document["entity"]

    def transfer(
        self,
        account_id: str,
        new_principal_id: str,
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        headers = {"X-Agent-Trust-Actor": actor}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        document = self._request(
            "POST",
            f"/v1/accounts/{quote(account_id, safe='')}/transfer",
            body={"new_principal_id": new_principal_id},
            query={"now": now},
            headers=headers,
        )
        return document["entity"]

    def narrow(
        self,
        grant_id: str,
        new_scope: Any,
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        headers = {"X-Agent-Trust-Actor": actor}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        scope_value = new_scope.to_dict() if hasattr(new_scope, "to_dict") else new_scope
        document = self._request(
            "POST",
            f"/v1/grants/{quote(grant_id, safe='')}/narrow",
            body={"scope": scope_value},
            query={"now": now},
            headers=headers,
        )
        return document["entity"]

    def suspend(
        self,
        entity_id: str,
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._transition(
            entity_id, "suspend", actor=actor, now=now, idempotency_key=idempotency_key
        )

    def revoke(
        self,
        entity_id: str,
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._transition(
            entity_id, "revoke", actor=actor, now=now, idempotency_key=idempotency_key
        )

    def retire(
        self,
        entity_id: str,
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._transition(
            entity_id, "retire", actor=actor, now=now, idempotency_key=idempotency_key
        )

    def deprecate(
        self,
        entity_id: str,
        *,
        actor: str,
        now: int,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._transition(
            entity_id,
            "deprecate",
            actor=actor,
            now=now,
            idempotency_key=idempotency_key,
        )

    # -- internals -----------------------------------------------------

    def _transition(
        self,
        entity_id: str,
        action: str,
        *,
        actor: str,
        now: int,
        idempotency_key: str | None,
    ) -> dict[str, Any]:
        headers = {"X-Agent-Trust-Actor": actor}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        document = self._request(
            "POST",
            f"/v1/entities/{quote(entity_id, safe='')}/{action}",
            query={"now": now},
            headers=headers,
        )
        return document["entity"]

    def _connection(self) -> http.client.HTTPConnection:
        return UnixHTTPConnection(self.socket_path, timeout=self.timeout)

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        if query:
            path = f"{path}?{urlencode(query)}"
        connection = self._connection()
        try:
            raw = None if body is None else json.dumps(body, sort_keys=True).encode("utf-8")
            request_headers = {"Content-Type": "application/json"}
            request_headers.update(headers or {})
            connection.request(method, path, body=raw, headers=request_headers)
            response = connection.getresponse()
            payload = response.read()
            document = json.loads(payload) if payload else {}
            if response.status >= 400:
                raise RegistryClientError(
                    document.get("code", "registry_error"),
                    document.get("message", "registry request failed"),
                    document.get("details"),
                )
            if not isinstance(document, dict):
                raise RegistryClientError(
                    "registry_error", "registry returned a non-object response"
                )
            return document
        except (OSError, http.client.HTTPException) as exc:
            raise RegistryClientError(
                "registry_unavailable", f"cannot reach registry socket: {exc}"
            ) from exc
        except json.JSONDecodeError as exc:
            raise RegistryClientError(
                "registry_error", f"registry returned invalid JSON: {exc}"
            ) from exc
        finally:
            connection.close()


class HttpsRegistryClient(RegistryClient):
    """A thin JSON client for a TLS registry endpoint."""

    def __init__(
        self,
        base_url: str,
        *,
        ssl_context: ssl.SSLContext,
        timeout: float = 5.0,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("registry URL must be https://host[:port]")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("registry URL must not contain a path, query, or fragment")
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.ssl_context = ssl_context
        self.timeout = timeout

    def close(self) -> None:
        return

    def __repr__(self) -> str:
        return f"HttpsRegistryClient(host={self.host!r}, port={self.port})"

    # The read/write surface is shared with RegistryClient. The methods below
    # are the same operations; only the connection differs.

    def _connection(self) -> http.client.HTTPConnection:
        return http.client.HTTPSConnection(
            self.host,
            self.port,
            context=self.ssl_context,
            timeout=self.timeout,
        )
