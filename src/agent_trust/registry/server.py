"""A small HTTP/JSON server over a Unix socket.

The server is an adapter around the registry library. It reads the clock at the
edge; the library methods still receive an explicit ``now``. Socket permissions
are 0600.
"""

from __future__ import annotations

import json
import os
import socketserver
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import parse_qs, unquote, urlparse

from agent_trust.core.errors import AgentTrustError
from agent_trust.registry.errors import (
    ActorNotAllowed,
    Conflict,
    IdempotencyConflict,
    InvalidTransition,
    NotFound,
    RegistryError,
    ScopeWiden,
    SnapshotTooOld,
    VersionConflict,
)
from agent_trust.registry.registry import Registry

MAX_BODY_BYTES = 1_000_000
KIND_PATHS = {
    "principal": "/v1/principals",
    "account": "/v1/accounts",
    "definition": "/v1/definitions",
    "instance": "/v1/instances",
    "grant": "/v1/grants",
}


class _RegistryServer(Protocol):
    registry: Registry
    clock: Callable[[], int]


class UnixRegistryServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        socket_path: str,
        registry: Registry,
        clock: Callable[[], int],
    ) -> None:
        self.registry = registry
        self.clock = clock
        super().__init__(socket_path, _Handler)


class TlsRegistryServer(ThreadingHTTPServer):
    """A TLS network adapter around the registry library."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        registry: Registry,
        clock: Callable[[], int],
        ssl_context: ssl.SSLContext,
    ) -> None:
        self.registry = registry
        self.clock = clock
        self.ssl_context = ssl_context
        super().__init__(server_address, _Handler)

    def get_request(self) -> tuple[Any, Any]:
        sock, addr = super().get_request()
        return self.ssl_context.wrap_socket(sock, server_side=True), addr


class _Handler(BaseHTTPRequestHandler):
    server: _RegistryServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        try:
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)
            if parsed.path in {"/health", "/ready"}:
                self._send(200, {"ok": True})
                return
            if parsed.path == "/.well-known/agent-trust":
                self._send(
                    200,
                    {
                        "product": "agent-trust-registry",
                        "version": "0.1.0",
                        "protocol": "agent-trust/v0.1",
                        "registry_id": self.server.registry.registry_id,
                    },
                )
                return
            if parsed.path == "/v1/snapshot":
                envelope = self.server.registry.snapshot(
                    _ids(query),
                    now=_now(query, self.server.clock),
                    min_version=_int(query, "min_version"),
                )
                self._send(200, {"snapshot": envelope})
                return
            if parsed.path == "/v1/entities":
                kind = query.get("kind", [None])[0]
                self._send(200, {"entities": self.server.registry.list(kind)})
                return
            if parsed.path.startswith("/v1/entities/"):
                entity_id = unquote(parsed.path[len("/v1/entities/") :])
                self._send(200, {"entity": self.server.registry.get(entity_id)})
                return
            if parsed.path == "/v1/events":
                since = _int(query, "since") or 0
                self._send(200, {"events": self.server.registry.events(since)})
                return
            self._send(404, {"code": "not_found", "message": "unknown endpoint"})
        except AgentTrustError as exc:
            self._send_error(exc)
        except (ValueError, TypeError) as exc:
            self._send(
                400,
                {"code": "invalid_input", "message": str(exc), "retryable": False},
            )

    def do_POST(self) -> None:
        try:
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)
            body = self._read_body()
            actor = self.headers.get("X-Agent-Trust-Actor", "operator:http")
            idempotency_key = self.headers.get("Idempotency-Key")
            now = _now(query, self.server.clock)

            if parsed.path in KIND_PATHS.values():
                entity = self.server.registry.register(
                    body,
                    actor=actor,
                    now=now,
                    idempotency_key=idempotency_key,
                )
                self._send(200, {"entity": entity})
                return
            if parsed.path.startswith("/v1/accounts/") and parsed.path.endswith("/transfer"):
                account_id = unquote(parsed.path[len("/v1/accounts/") : -len("/transfer")])
                entity = self.server.registry.transfer(
                    account_id,
                    body["new_principal_id"],
                    actor=actor,
                    now=now,
                    idempotency_key=idempotency_key,
                )
                self._send(200, {"entity": entity})
                return
            if parsed.path.startswith("/v1/grants/") and parsed.path.endswith("/narrow"):
                grant_id = unquote(parsed.path[len("/v1/grants/") : -len("/narrow")])
                entity = self.server.registry.narrow(
                    grant_id,
                    body["scope"],
                    actor=actor,
                    now=now,
                    idempotency_key=idempotency_key,
                )
                self._send(200, {"entity": entity})
                return
            if parsed.path.startswith("/v1/entities/"):
                suffix = parsed.path[len("/v1/entities/") :]
                entity_id, _, action = suffix.partition("/")
                if action not in {"suspend", "revoke", "retire", "deprecate"}:
                    self._send(404, {"code": "not_found", "message": "unknown endpoint"})
                    return
                method = getattr(self.server.registry, action)
                entity = method(
                    unquote(entity_id),
                    actor=actor,
                    now=now,
                    idempotency_key=idempotency_key,
                )
                self._send(200, {"entity": entity})
                return
            self._send(404, {"code": "not_found", "message": "unknown endpoint"})
        except AgentTrustError as exc:
            self._send_error(exc)
        except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
            self._send(
                400,
                {"code": "invalid_input", "message": str(exc), "retryable": False},
            )

    def _read_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length > MAX_BODY_BYTES:
            raise RegistryError("request body is too large")
        raw = self.rfile.read(length) if length else b"{}"
        document = json.loads(raw)
        if not isinstance(document, dict):
            raise ValueError("request body must be a JSON object")
        return document

    def _send(self, status: int, data: dict[str, Any]) -> None:
        raw = json.dumps(data, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_error(self, exc: AgentTrustError) -> None:
        status = 400
        if isinstance(exc, NotFound):
            status = 404
        elif isinstance(exc, ActorNotAllowed):
            status = 403
        elif isinstance(exc, SnapshotTooOld):
            status = 410
        elif isinstance(
            exc,
            (
                Conflict,
                VersionConflict,
                IdempotencyConflict,
                InvalidTransition,
                ScopeWiden,
            ),
        ):
            status = 409
        self._send(
            status,
            {
                "code": str(exc.reason),
                "message": str(exc),
                "retryable": False,
                "details": exc.details,
            },
        )


def make_server(
    registry: Registry,
    socket_path: str | Path,
    *,
    clock: Callable[[], int],
) -> UnixRegistryServer:
    if not hasattr(socketserver, "ThreadingUnixStreamServer"):
        raise RuntimeError("Unix sockets are not available on this platform")
    path = Path(socket_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    server = UnixRegistryServer(str(path), registry, clock)
    os.chmod(path, 0o600)
    return server


def make_tls_server(
    registry: Registry,
    host: str,
    port: int,
    ssl_context: ssl.SSLContext,
    *,
    clock: Callable[[], int],
) -> TlsRegistryServer:
    return TlsRegistryServer((host, port), registry, clock, ssl_context)


@contextmanager
def serve_tls(
    registry: Registry,
    host: str,
    port: int,
    ssl_context: ssl.SSLContext,
    *,
    clock: Callable[[], int],
) -> Iterator[TlsRegistryServer]:
    """Run a TLS registry server in a background thread for tests and demos."""

    server = make_tls_server(registry, host, port, ssl_context, clock=clock)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def serve_tls_forever(
    registry: Registry,
    host: str,
    port: int,
    ssl_context: ssl.SSLContext,
    *,
    clock: Callable[[], int],
) -> None:
    """Run a blocking TLS registry server."""

    server = make_tls_server(registry, host, port, ssl_context, clock=clock)
    try:
        server.serve_forever()
    finally:
        server.server_close()


@contextmanager
def serve(
    registry: Registry,
    socket_path: str | Path,
    *,
    clock: Callable[[], int],
) -> Iterator[UnixRegistryServer]:
    """Run a registry server in a background thread for tests and demos."""

    server = make_server(registry, socket_path, clock=clock)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        Path(socket_path).unlink(missing_ok=True)


def serve_forever(
    registry: Registry,
    socket_path: str | Path,
    *,
    clock: Callable[[], int],
) -> None:
    """Run a blocking registry server."""

    server = make_server(registry, socket_path, clock=clock)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        Path(socket_path).unlink(missing_ok=True)


def _now(query: dict[str, list[str]], clock: Callable[[], int]) -> int:
    value = query.get("now", [None])[0]
    return clock() if value is None else int(value)


def _int(query: dict[str, list[str]], name: str) -> int | None:
    value = query.get(name, [None])[0]
    return None if value is None else int(value)


def _ids(query: dict[str, list[str]]) -> list[str] | None:
    value = query.get("ids", [None])[0]
    if value is None or value == "":
        return None
    return [item for item in value.split(",") if item]
