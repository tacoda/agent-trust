from __future__ import annotations

import pytest

from agent_trust import canonical, scope
from agent_trust.core.errors import ScopeError


def cap(action: str, resource: str) -> scope.Capability:
    return scope.Capability(action, resource)


@pytest.mark.parametrize(
    ("parent", "child", "expected"),
    [
        (cap("*", "repo:**"), cap("a.b", "repo:acme/widgets"), True),
        (cap("a.b", "repo:acme/**"), cap("a.b", "repo:acme"), True),
        (cap("a.b", "repo:acme/**"), cap("a.b", "repo:acme/widgets/comments"), True),
        (cap("a.b", "repo:acme/*"), cap("a.b", "repo:acme/widgets"), True),
        (cap("a.b", "repo:acme/*"), cap("a.b", "repo:acme/widgets/comments"), False),
        (cap("a.b", "repo:acme/*"), cap("a.b", "repo:acme/**"), False),
        (cap("a.b", "repo:**"), cap("a.b", "repo:acme/**"), True),
        (cap("a.b", "repo:acme/**"), cap("a.b", "repo:**"), False),
        (cap("a.b", "repo:acme/*"), cap("a.c", "repo:acme/widgets"), False),
        (cap("a.b", "repo:acme/*"), cap("a.b", "issue:acme/widgets"), False),
        (cap("a.b", "repo:acme/*"), cap("a.b", "repo:acme/*"), True),
        (cap("a.b", "repo:acme/*"), cap("a.b", "repo:acme/WIDGETS"), True),
    ],
)
def test_covers(parent, child, expected):
    assert scope.covers(parent, child) is expected


def test_capability_parse_and_string():
    capability = scope.Capability.parse("github.issue.read@repo:acme/widgets")
    assert capability.action == "github.issue.read"
    assert capability.resource == "repo:acme/widgets"
    assert str(capability) == "github.issue.read@repo:acme/widgets"
    assert capability.to_dict() == {
        "action": "github.issue.read",
        "resource": "repo:acme/widgets",
    }


@pytest.mark.parametrize(
    "value",
    [
        "noseparator",
        "two@separators@here",
        "@repo:acme/widgets",
        "a.b@",
    ],
)
def test_capability_parse_rejects(value):
    with pytest.raises(ScopeError):
        scope.Capability.parse(value)


@pytest.mark.parametrize(
    "action",
    ["", "A.b", "a..b", ".a", "a.", "a/b", "*.*"],
)
def test_invalid_actions(action):
    with pytest.raises(ScopeError):
        scope.validate_action(action)


@pytest.mark.parametrize(
    "resource",
    [
        "",
        "noscheme",
        "repo:",
        "repo:/acme",
        "repo:acme/",
        "Repo:acme/widgets",
        "repo:**/widgets",
        "repo:acme/widget$",
        "1repo:acme/widgets",
    ],
)
def test_invalid_resources(resource):
    with pytest.raises(ScopeError):
        scope.parse_resource(resource)


def test_scope_canonicalizes_capabilities():
    value = scope.Scope.from_dict(
        {
            "capabilities": [
                {"action": "b.c", "resource": "repo:z"},
                {"action": "a.b", "resource": "repo:y"},
                {"action": "a.b", "resource": "repo:y"},
            ],
            "constraints": {"tokens": 10, "calls": 2},
        }
    )
    assert [str(capability) for capability in value.capabilities] == ["a.b@repo:y", "b.c@repo:z"]
    assert list(value.constraints) == ["calls", "tokens"]


@pytest.mark.parametrize(
    ("child", "parent", "expected"),
    [
        (
            {"capabilities": [cap("a.b", "repo:acme/*")], "constraints": {"tokens": 50}},
            {"capabilities": [cap("a.b", "repo:acme/**")], "constraints": {"tokens": 100}},
            True,
        ),
        (
            {"capabilities": [cap("a.b", "repo:**")], "constraints": {"tokens": 50}},
            {"capabilities": [cap("a.b", "repo:acme/*")], "constraints": {"tokens": 100}},
            False,
        ),
        (
            {"capabilities": [cap("a.b", "repo:acme/*")], "constraints": {"tokens": 150}},
            {"capabilities": [cap("a.b", "repo:acme/**")], "constraints": {"tokens": 100}},
            False,
        ),
        (
            {"capabilities": [cap("a.b", "repo:acme/*")], "constraints": {}},
            {"capabilities": [cap("a.b", "repo:acme/**")], "constraints": {"tokens": 100}},
            False,
        ),
        (
            {
                "capabilities": [cap("a.b", "repo:acme/*")],
                "constraints": {"tokens": 10, "calls": 1},
            },
            {"capabilities": [cap("a.b", "repo:acme/**")], "constraints": {"tokens": 100}},
            True,
        ),
        (
            {"capabilities": [], "constraints": {}},
            {"capabilities": [cap("a.b", "repo:**")], "constraints": {}},
            True,
        ),
    ],
)
def test_subset(child, parent, expected):
    assert scope.subset(scope.Scope.from_dict(child), scope.Scope.from_dict(parent)) is expected


def test_effective_is_conservative():
    signed = scope.Scope.from_dict(
        {
            "capabilities": [cap("a.b", "repo:acme/**")],
            "constraints": {"tokens": 1000},
        }
    )
    registry = scope.Scope.from_dict(
        {
            "capabilities": [cap("a.b", "repo:acme/widgets")],
            "constraints": {"tokens": 500},
        }
    )
    ceiling = scope.Scope.from_dict(
        {
            "capabilities": [cap("a.b", "repo:**")],
            "constraints": {"tokens": 2000},
        }
    )
    result = scope.effective(signed, registry, ceiling)
    assert scope.subset(result, signed)
    assert scope.subset(result, registry)
    assert scope.subset(result, ceiling)
    assert result.constraints == {"tokens": 500}


def test_effective_drops_uncovered_capability():
    signed = scope.Scope.from_dict({"capabilities": [cap("a.b", "repo:acme/*")]})
    registry = scope.Scope.from_dict({"capabilities": [cap("a.b", "repo:other/*")]})
    assert not scope.effective(signed, registry).capabilities


def test_scope_roundtrip():
    value = scope.Scope.from_dict(
        {
            "capabilities": [cap("a.b", "repo:acme/**")],
            "constraints": {"tokens": 10},
        }
    )
    encoded = canonical.encode(value.to_dict())
    assert scope.Scope.from_dict(canonical.decode(encoded)) == value


def test_scope_rejects_unknown_fields():
    with pytest.raises(ScopeError):
        scope.Scope.from_dict({"capabilities": [], "extra": 1})


def test_scope_rejects_negative_constraint():
    with pytest.raises(ScopeError):
        scope.Scope.from_dict({"capabilities": [], "constraints": {"tokens": -1}})


def test_scope_constraints_are_immutable():
    value = scope.Scope.from_dict({"capabilities": [], "constraints": {"tokens": 1}})
    with pytest.raises(TypeError):
        value.constraints["tokens"] = 2  # type: ignore[index]
