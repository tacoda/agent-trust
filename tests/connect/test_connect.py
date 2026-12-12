from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent_trust.connect import (
    ConnectorUnavailable,
    ConnectService,
    GitHubConnector,
    HttpConnector,
    StaticConnector,
    UnknownObject,
)
from agent_trust.core.deny import DenyReason
from agent_trust.core.errors import VerificationError

T0 = 1_786_000_000


def test_static_connector_and_service(keys):
    service = ConnectService(
        keys.connect,
        {"github": StaticConnector("active", attributes={"owner": "acme"})},
    )
    statement = service.check("github:acme/widgets", now=T0)
    payload = service.verify(statement, now=T0 + 1)
    assert payload.state == "active"
    assert payload.attributes == {"owner": "acme"}
    assert payload.object == "github:acme/widgets"
    assert payload.expires_at == T0 + 60


def test_suspended_and_unknown(keys):
    service = ConnectService(
        keys.connect,
        {
            "github": StaticConnector("suspended"),
            "other": StaticConnector("unknown"),
        },
    )
    assert (
        service.verify(service.check("github:acme/widgets", now=T0), now=T0 + 1).state
        == "suspended"
    )
    assert service.verify(service.check("other:thing", now=T0), now=T0 + 1).state == "unknown"


def test_unknown_scheme(keys):
    service = ConnectService(keys.connect, {})
    with pytest.raises(UnknownObject):
        service.check("github:acme/widgets", now=T0)


def test_stale_statement(keys):
    service = ConnectService(keys.connect, {"github": StaticConnector("active")}, ttl=10)
    statement = service.check("github:acme/widgets", now=T0)
    with pytest.raises(VerificationError) as excinfo:
        service.verify(statement, now=T0 + 11)
    assert str(excinfo.value.reason) == DenyReason.OBJECT_STATE_STALE


def test_connector_outage(keys):
    service = ConnectService(
        keys.connect,
        {"github": StaticConnector("active", error=ConnectorUnavailable("github is down"))},
    )
    with pytest.raises(ConnectorUnavailable):
        service.check("github:acme/widgets", now=T0)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/active":
            self._json(200, {"state": "active", "name": "widgets"})
        elif self.path == "/suspended":
            self._json(200, {"state": "suspended"})
        elif self.path == "/missing":
            self._json(404, {"state": "unknown"})
        elif self.path == "/error":
            self._json(500, {"state": "active"})
        elif self.path == "/repos/acme/widgets":
            self._json(
                200,
                {
                    "archived": False,
                    "disabled": False,
                    "visibility": "public",
                    "default_branch": "main",
                    "owner": {"login": "acme"},
                },
            )
        elif self.path == "/repos/acme/archived":
            self._json(200, {"archived": True, "owner": {"login": "acme"}})
        else:
            self._json(404, {"state": "unknown"})

    def _json(self, status, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@contextmanager
def http_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_connector(keys):
    with http_server() as base:
        connector = HttpConnector(f"{base}/{{id}}", attributes=("name",))
        service = ConnectService(keys.connect, {"http": connector})
        active = service.verify(service.check("http:active", now=T0), now=T0 + 1)
        assert active.state == "active"
        assert active.attributes == {"name": "widgets"}
        missing = service.verify(service.check("http:missing", now=T0), now=T0 + 1)
        assert missing.state == "unknown"
        with pytest.raises(ConnectorUnavailable):
            service.check("http:error", now=T0)


def test_github_connector(keys):
    with http_server() as base:
        connector = GitHubConnector(token="test", api_base=base)
        service = ConnectService(keys.connect, {"github": connector})
        active = service.verify(service.check("github:acme/widgets", now=T0), now=T0 + 1)
        assert active.state == "active"
        assert active.source == "github"
        assert active.attributes["owner"] == "acme"
        archived = service.verify(service.check("github:acme/archived", now=T0), now=T0 + 1)
        assert archived.state == "suspended"
        missing = service.verify(service.check("github:acme/missing", now=T0), now=T0 + 1)
        assert missing.state == "unknown"
