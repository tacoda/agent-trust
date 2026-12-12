# 0009 — HTTP/JSON over a Unix socket for the local registry

**Status:** Accepted
**Date:** 2026-12-12

## Context

The registry is a library, but the implementation also needs a process boundary
so the authority and CLI can run outside the registry's write scope. The
contract says HTTP/JSON over a Unix socket by default and TLS for network
deployment.

A full web framework is unnecessary for one local process. The registry is a
small set of JSON reads and writes.

## Decision

- Use Python's standard `http.server` and `socketserver.ThreadingUnixStreamServer`
  for a local registry adapter.
- Expose `/health`, `/ready`, `/.well-known/agent-trust`, `/v1/snapshot`,
  `/v1/entities`, `/v1/events`, and the write paths in `spec/`.
- Bind the socket with mode `0600` and create it in the local state directory or
  a caller-supplied path.
- Read the clock at the adapter edge. The registry library methods still receive
  an explicit `now`.
- Keep the client in `agent_trust.registry.client`; it implements the same
  `snapshot` and `register` surface the authority needs.
- No mTLS or operator token in v0.1. The local socket is a development and
  single-user boundary. Network deployment requires TLS with peer
  authentication and an operator identity.

## Consequences

- No web-framework dependency in the registry module.
- The authority can use either the library or the socket client without a
  product import.
- The socket adapter is replaceable by another HTTP implementation that follows
  the same JSON contract.
- The local adapter is not a production network service.
