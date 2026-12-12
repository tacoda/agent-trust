from __future__ import annotations

import ipaddress
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import DNSName, ExtendedKeyUsageOID, IPAddress, NameOID

from agent_trust.registry import HttpsRegistryClient, RegistryClientError, make_tls_server
from agent_trust.registry import tls as registry_tls

T0 = 1_786_000_000


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _name(value: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def _write_key(path: Path, key) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def _write_cert(path: Path, cert: x509.Certificate) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _certificate(
    *,
    subject: str,
    issuer: str,
    public_key,
    issuer_key,
    ca: bool = False,
    server: bool = False,
    client: bool = False,
) -> x509.Certificate:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=server,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if server:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [DNSName("localhost"), IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    if client:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
    return builder.sign(issuer_key, hashes.SHA256())


def _pki(tmp_path: Path) -> dict[str, Path]:
    ca_key = _key()
    ca_cert = _certificate(
        subject="test-ca",
        issuer="test-ca",
        public_key=ca_key.public_key(),
        issuer_key=ca_key,
        ca=True,
    )
    server_key = _key()
    server_cert = _certificate(
        subject="localhost",
        issuer="test-ca",
        public_key=server_key.public_key(),
        issuer_key=ca_key,
        server=True,
    )
    client_key = _key()
    client_cert = _certificate(
        subject="test-client",
        issuer="test-ca",
        public_key=client_key.public_key(),
        issuer_key=ca_key,
        client=True,
    )
    paths = {
        "ca": tmp_path / "ca.pem",
        "server_cert": tmp_path / "server.pem",
        "server_key": tmp_path / "server.key",
        "client_cert": tmp_path / "client.pem",
        "client_key": tmp_path / "client.key",
    }
    _write_cert(paths["ca"], ca_cert)
    _write_cert(paths["server_cert"], server_cert)
    _write_key(paths["server_key"], server_key)
    _write_cert(paths["client_cert"], client_cert)
    _write_key(paths["client_key"], client_key)
    return paths


def _server(registry, paths, *, require_client_cert=False):
    context = registry_tls.server_context(
        str(paths["server_cert"]),
        str(paths["server_key"]),
        ca_file=str(paths["ca"]),
        require_client_cert=require_client_cert,
    )
    server = make_tls_server(registry, "127.0.0.1", 0, context, clock=lambda: T0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _client(port: int, paths, *, client_cert=True):
    context = registry_tls.client_context(
        ca_file=str(paths["ca"]),
        certfile=str(paths["client_cert"]) if client_cert else None,
        keyfile=str(paths["client_key"]) if client_cert else None,
    )
    return HttpsRegistryClient(f"https://localhost:{port}", ssl_context=context)


def test_tls_registry_roundtrip(registry, tmp_path):
    paths = _pki(tmp_path)
    server, thread = _server(registry, paths)
    try:
        client = _client(server.server_address[1], paths)
        assert client.health()["ok"] is True
        entity = client.register(
            {
                "kind": "principal",
                "id": "principal:tls@acme",
                "org": "acme",
                "status": "active",
                "version": 0,
                "ext": {},
            },
            actor="operator:tls",
            now=T0,
        )
        assert entity["id"] == "principal:tls@acme"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_mtls_accepts_a_trusted_client(registry, tmp_path):
    paths = _pki(tmp_path)
    server, thread = _server(registry, paths, require_client_cert=True)
    try:
        client = _client(server.server_address[1], paths)
        assert client.health()["ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_mtls_rejects_a_client_without_a_certificate(registry, tmp_path):
    paths = _pki(tmp_path)
    server, thread = _server(registry, paths, require_client_cert=True)
    try:
        client = _client(server.server_address[1], paths, client_cert=False)
        with pytest.raises(RegistryClientError):
            client.health()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
