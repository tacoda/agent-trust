# 03 — Capability scopes

A grant says what an actor may do. A scope must be expressible, matchable, and
provably attenuable without a solver.

## Capability

A capability is:

```json
{"action": "github.issue.read", "resource": "repo:acme/widgets"}
```

The compact string form is `action@resource`:
`github.issue.read@repo:acme/widgets`.

### Action grammar

An action is one of:

- `*`, which covers every action;
- a dot-separated sequence of segments, each matching
  `^[a-z][a-z0-9_-]*$`.

Examples: `call`, `github.issue.read`, `storage.object.put`.

No uppercase, no empty segment, no leading or trailing dot, maximum 256
characters.

### Resource grammar

A resource is `scheme:selector`.

- `scheme` matches `^[a-z][a-z0-9+.-]*$`, maximum 32 characters.
- `selector` is a `/`-separated sequence of segments.
- A segment is:
  - a literal matching `^[A-Za-z0-9._~-]+$`;
  - `*`, exactly one segment;
  - `**`, zero or more segments, final only.
- No empty segment. Maximum 64 segments, 128 characters per segment, 2048
  characters total.

Examples:

| Resource | Meaning |
|---|---|
| `repo:acme/widgets` | one concrete repository |
| `repo:acme/*` | any one segment under `acme` |
| `repo:acme/**` | `acme` and anything below it |
| `repo:**` | any repository resource |
| `issue:acme/42` | one concrete issue |

A concrete resource MUST NOT contain `*` or `**`. A request names a concrete
action and resource. A grant names patterns.

This is not a URL grammar. `repo:acme/widgets` is a logical resource, not a
scheme-relative URL. An adapter that maps URLs to resources is a product
concern, not part of the grammar.

## Coverage

`covers(parent, child)` answers: is every concrete resource matched by `child`
also matched by `parent`?

Rules:

- Action: `*` covers every child action. Otherwise the actions must be equal.
  A concrete parent does not cover a child wildcard.
- Scheme: must be equal.
- Selector, parent without `**`:
  - child must not end in `**`;
  - lengths must be equal;
  - each parent segment must cover the child segment.
- Selector, parent with final `**`:
  - child may or may not end in `**`;
  - the child prefix must be at least as long as the parent prefix;
  - each parent prefix segment must cover the corresponding child prefix
    segment.
- Segment coverage:
  - parent `*` covers a literal child segment or `*`;
  - parent `*` does not cover `**`;
  - parent literal covers only the same literal;
  - parent literal does not cover `*` or `**`.

Consequences:

- `repo:acme/**` covers `repo:acme` (zero trailing segments).
- `repo:acme/**` covers `repo:acme/widgets/comments`.
- `repo:acme/*` does not cover `repo:acme/widgets/comments`.
- `repo:acme/*` does not cover `repo:acme/**`.
- `**` does not cover the empty selector; a resource must have at least one
  segment. `repo:**` covers `repo:acme`, not `repo:`.

## Scope

```json
{
  "capabilities": [
    {"action": "github.issue.read", "resource": "repo:acme/**"}
  ],
  "constraints": {"tokens": 100000}
}
```

- `capabilities` is a set. Duplicates are removed. The canonical order is by
  `(action, resource)`.
- `constraints` is a map from a lowercase name to a non-negative integer upper
  bound. Missing means unbounded.

## Attenuation

A child scope is a subset of a parent scope when:

1. every child capability is covered by at least one parent capability; and
2. every parent constraint is present in the child at a value less than or
   equal to the parent value.

A child capability that would need the union of two parent capabilities is
split into two capabilities. The parent is responsible for storing a canonical
split; the subset check does not invent one.

A child MAY add a constraint the parent does not have. That is a further
restriction, not a widening.

If the child has no capabilities, it grants nothing. The constraint rule still
applies; an implementation may accept or reject an empty child with a wider
constraint, but it MUST NOT treat it as authority.

## Effective scope

The effective scope of a request is the intersection of three layers:

- the signed grant's scope;
- the registry grant record's current scope, which may have been narrowed;
- the account's scope ceiling.

The reference function is conservative:

1. Start from the registry scope if present, otherwise the signed scope.
2. Keep a capability only if every other layer has at least one capability that
   covers it.
3. For each constraint name present in any layer, take the minimum value.

If a layer stores a non-canonical split, the function may drop a capability. It
never widens. The gate MUST treat a dropped capability as a denial for that
action.

## Request matching

A request names a concrete `action` and `resource`. The gate checks:

1. the effective scope covers the request; and
2. any policy layer allows the action.

Scope coverage does not consult object state or policy. Those are separate
checks in [05-verification.md](05-verification.md).

## Test vectors

`fixtures/scope.json` contains coverage, matching, subset, effective-scope, and
invalid-grammar cases. Property tests in `tests/core/test_scope.py` check
reflexivity, transitivity, and effective-scope attenuation on generated values.
