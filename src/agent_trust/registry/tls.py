"""TLS helpers for the registry network adapter."""

from __future__ import annotations

import ssl


def server_context(
    certfile: str,
    keyfile: str,
    *,
    ca_file: str | None = None,
    require_client_cert: bool = False,
) -> ssl.SSLContext:
    """Build a server context with TLS 1.2 or later."""

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile, keyfile)
    if require_client_cert:
        if ca_file is None:
            raise ValueError("mTLS requires a CA file")
        context.load_verify_locations(cafile=ca_file)
        context.verify_mode = ssl.CERT_REQUIRED
    elif ca_file is not None:
        context.load_verify_locations(cafile=ca_file)
    return context


def client_context(
    *,
    ca_file: str,
    certfile: str | None = None,
    keyfile: str | None = None,
) -> ssl.SSLContext:
    """Build a client context with a pinned CA and optional client certificate."""

    if (certfile is None) != (keyfile is None):
        raise ValueError("provide both certfile and keyfile, or neither")
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if certfile is not None:
        context.load_cert_chain(certfile, keyfile)
    return context
