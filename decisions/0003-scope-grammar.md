# 0003 — Capability scope grammar with decidable attenuation

**Status:** Accepted
**Date:** 2026-12-11
**Ported from:** `agent-registries/decisions/0004-scope-grammar.md`

## Context

A grant must answer "may this actor do this action on this resource?" and a child
grant must be provably a subset of its parent. Regex or a general policy
language makes the subset question undecidable or solver-dependent.

## Decision

A capability is `{action, resource}`.

- Action is `*` or dot-separated lowercase tokens.
- Resource is `scheme:selector`.
- Selector segments are literals, `*` (one segment), or `**` (zero or more
  segments, final only).
- No regex, no character classes, no negation.
- A scope is a capability set plus integer upper-bound constraints.

A child scope is a subset when every child capability is covered by at least one
parent capability and every parent constraint is present at a value less than or
equal to the parent's.

## Consequences

- `covers()` and `subset()` are pure, small, and property-testable.
- No solver dependency; every gate can enforce attenuation.
- Some APIs need an adapter to normalize tool and path names.
- Attribute conditions belong in constraints or the policy layer.
