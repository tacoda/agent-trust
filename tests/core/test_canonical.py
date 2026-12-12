from __future__ import annotations

import pytest

from agent_trust import canonical
from agent_trust.core.errors import CanonicalJSONError


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, "null"),
        (True, "true"),
        (False, "false"),
        (0, "0"),
        (-1, "-1"),
        (2**53 - 1, "9007199254740991"),
        ({"b": 1, "a": 2}, '{"a":2,"b":1}'),
        ({"z": None, "a": [True, False]}, '{"a":[true,false],"z":null}'),
        ("café", '"café"'),
        ('quote"slash\\', '"quote\\"slash\\\\"'),
        ("line\n", '"line\\n"'),
        ("tab\t", '"tab\\t"'),
    ],
)
def test_encode_vectors(value, expected):
    assert canonical.dump(value) == expected
    assert canonical.encode(value) == expected.encode("utf-8")


def test_keys_sort_by_code_point():
    value = {"z": 1, "é": 2, "a": 3}
    assert canonical.dump(value) == '{"a":3,"z":1,"é":2}'


def test_decode_and_reencode():
    assert canonical.decode(' { "b" : 1, "a" : 2 } ') == {"a": 2, "b": 1}
    assert canonical.reencode(' { "b" : 1, "a" : 2 } ') == b'{"a":2,"b":1}'
    assert canonical.is_canonical('{"a":2,"b":1}')
    assert not canonical.is_canonical('{"b":1,"a":2}')


@pytest.mark.parametrize(
    "document",
    [
        "1.5",
        "1e3",
        "NaN",
        "Infinity",
        "-Infinity",
        '{"a":1,"a":2}',
        "9007199254740992",
        "-9007199254740992",
        "\ufeff{}",
        '"e\u0301"',
        '"\\ud800"',
    ],
)
def test_decode_rejects(document: str):
    with pytest.raises(CanonicalJSONError):
        canonical.decode(document)


@pytest.mark.parametrize(
    "value",
    [
        1.0,
        float("nan"),
        float("inf"),
        2**53,
        "e\u0301",
        {1: "x"},
        (1, 2),
        b"bytes",
        {"ok": float("nan")},
        ["ok", 1.5],
    ],
)
def test_encode_rejects(value):
    with pytest.raises(CanonicalJSONError):
        canonical.encode(value)


def test_decode_rejects_invalid_utf8():
    with pytest.raises(CanonicalJSONError):
        canonical.decode(b"\xff")


def test_error_has_stable_reason():
    with pytest.raises(CanonicalJSONError) as excinfo:
        canonical.decode("1.5")
    assert excinfo.value.reason == "canonical_json_invalid"
