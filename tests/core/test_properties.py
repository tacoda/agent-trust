from __future__ import annotations

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from agent_trust import canonical, scope

action_segment = st.from_regex(r"[a-z][a-z0-9_-]{0,7}", fullmatch=True)
action = st.one_of(st.just("*"), st.lists(action_segment, min_size=1, max_size=3).map(".".join))
literal = st.from_regex(r"[A-Za-z0-9._~-]{1,8}", fullmatch=True)
segment = st.one_of(literal, st.just("*"))
segments = st.lists(segment, min_size=1, max_size=4)
scheme = st.sampled_from(["repo", "issue", "db"])


@st.composite
def resources(draw) -> str:
    parts = draw(segments)
    if draw(st.booleans()):
        parts = [*parts, "**"]
    return f"{draw(scheme)}:{'/'.join(parts)}"


@st.composite
def capabilities(draw) -> scope.Capability:
    return scope.Capability(draw(action), draw(resources()))


UNIVERSE = (
    scope.Capability("a.b", "repo:acme/**"),
    scope.Capability("a.b", "repo:acme/*"),
    scope.Capability("a.b", "repo:acme/widgets"),
    scope.Capability("a.b", "repo:**"),
    scope.Capability("a.b", "issue:acme/**"),
    scope.Capability("a.c", "repo:acme/**"),
)
constraints = st.dictionaries(
    st.sampled_from(["tokens", "calls"]),
    st.integers(min_value=0, max_value=1000),
    max_size=2,
)
scopes = st.builds(
    lambda caps, limits: scope.Scope(tuple(caps), limits),
    st.lists(st.sampled_from(UNIVERSE), max_size=4),
    constraints,
)


@given(capabilities())
@settings(max_examples=200)
def test_covers_is_reflexive(capability):
    assert scope.covers(capability, capability)


@given(scopes)
@settings(max_examples=200)
def test_subset_is_reflexive(value):
    assert scope.subset(value, value)


@given(scopes, scopes, scopes)
@settings(
    max_examples=300,
    suppress_health_check=[HealthCheck.filter_too_much],
)
def test_subset_is_transitive(a, b, c):
    assume(scope.subset(a, b))
    assume(scope.subset(b, c))
    assert scope.subset(a, c)


@given(scopes, st.one_of(scopes, st.none()), st.one_of(scopes, st.none()))
@settings(max_examples=300)
def test_effective_is_subset_of_every_layer(signed, registry, ceiling):
    result = scope.effective(signed, registry, ceiling)
    assert scope.subset(result, signed)
    if registry is not None:
        assert scope.subset(result, registry)
    if ceiling is not None:
        assert scope.subset(result, ceiling)


@given(scopes)
@settings(max_examples=200)
def test_scope_roundtrip(value):
    encoded = canonical.encode(value.to_dict())
    assert scope.Scope.from_dict(canonical.decode(encoded)) == value
