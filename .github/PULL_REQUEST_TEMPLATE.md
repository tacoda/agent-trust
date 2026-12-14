## Summary

What changed and why?

## Type

- [ ] Specification or schema change
- [ ] Conformance fixture or runner change
- [ ] Reference implementation change
- [ ] Documentation, governance, or tooling change
- [ ] Security fix

## Checklist

- [ ] The specification and reference implementation agree, or the pull request
      explains why only one changed.
- [ ] A conformance case covers new behavior another implementation must match.
- [ ] Fixtures were regenerated with `scripts/gen_fixtures.py` or
      `scripts/gen_pq_fixtures.py` and were not hand-edited.
- [ ] Tests, lint, format, and conformance checks pass.
- [ ] Commits are signed off under the Developer Certificate of Origin
      (`git commit -s`).
- [ ] I followed the Code of Conduct.

## Security review note

Required when the change touches a signed object, key, trust boundary, denial
code, verification order, or persistent state:

- Signed object, key, or trust boundary changed:
- Denial code that covers failure:
- Persistent state involved:
- Does this widen scope, trust, or key access?
- New conformance case:

## Related issues

Fixes #
