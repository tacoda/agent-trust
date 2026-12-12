r"""Agent Trust Canonical JSON (AT-CJ).

One byte representation for every signed object. The rules are deliberately
small enough for independent implementations to match exactly:

* UTF-8, no byte-order mark.
* Object keys are strings, sorted by Unicode code point.
* No insignificant whitespace.
* Integers only, in the inclusive range ``-(2**53 - 1) .. 2**53 - 1``.
* Floating-point numbers, ``NaN``, and infinities are rejected.
* Strings are NFC and contain no lone surrogates.
* Strings escape only ``"``, ``\``, the five short control escapes, and other
  characters below U+0020 as ``\u00xx``.
* Duplicate object keys are rejected while parsing.
* Arrays preserve order.

The encoder and the strict parser are both here so that a value read from the
wire can be re-encoded and compared byte for byte.
"""

from __future__ import annotations

import json
import unicodedata
from typing import Any

from agent_trust.core.errors import CanonicalJSONError

MAX_SAFE_INT = 2**53 - 1

_SHORT_ESCAPES = {
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def encode(value: Any) -> bytes:
    """Encode ``value`` as AT-CJ bytes.

    Raises :class:`CanonicalJSONError` for any value that cannot be represented
    unambiguously.
    """

    return _encode(value).encode("utf-8")


def dump(value: Any) -> str:
    """Encode ``value`` as an AT-CJ string."""

    return _encode(value)


def decode(data: str | bytes) -> Any:
    """Strictly parse AT-CJ or ordinary JSON into plain Python values.

    The parser accepts any valid JSON that satisfies the AT-CJ value rules. It
    rejects duplicate keys, floats, non-finite numbers, out-of-range integers,
    non-NFC strings, and lone surrogates.
    """

    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalJSONError("input is not valid UTF-8") from exc
    elif isinstance(data, str):
        text = data
    else:
        raise CanonicalJSONError(f"expected str or bytes, got {type(data).__name__}")

    if text.startswith("\ufeff"):
        raise CanonicalJSONError("byte-order mark is not allowed")

    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_pairs,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except CanonicalJSONError:
        raise
    except json.JSONDecodeError as exc:
        raise CanonicalJSONError(
            f"invalid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}"
        ) from exc
    except ValueError as exc:
        raise CanonicalJSONError(f"invalid JSON value: {exc}") from exc

    _validate_value(value, path="$")
    return value


def reencode(data: str | bytes) -> bytes:
    """Parse ``data`` strictly and return its canonical bytes."""

    return encode(decode(data))


def is_canonical(data: str | bytes) -> bool:
    """Return whether ``data`` is already in canonical form."""

    try:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        return reencode(raw) == raw
    except CanonicalJSONError:
        return False


def _encode(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        _check_int(value, "$")
        return str(value)
    if isinstance(value, float):
        raise CanonicalJSONError("floating-point numbers are not allowed")
    if isinstance(value, str):
        return _encode_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalJSONError(f"object keys must be strings, got {type(key).__name__}")
        parts: list[str] = []
        for key in sorted(value):
            _check_string(key, "$")
            parts.append(_encode_string(key) + ":" + _encode(value[key]))
        return "{" + ",".join(parts) + "}"
    raise CanonicalJSONError(f"unsupported value type: {type(value).__name__}")


def _encode_string(value: str) -> str:
    _check_string(value, "$")
    out = ['"']
    for char in value:
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[char])
        elif ord(char) < 0x20:
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _check_string(value: str, path: str) -> None:
    if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise CanonicalJSONError(f"lone surrogate is not allowed at {path}")
    if not unicodedata.is_normalized("NFC", value):
        raise CanonicalJSONError(f"string is not NFC-normalized at {path}")


def _check_int(value: int, path: str) -> None:
    if value < -MAX_SAFE_INT or value > MAX_SAFE_INT:
        raise CanonicalJSONError(f"integer outside the safe range at {path}")


def _validate_value(value: Any, path: str) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        _check_int(value, path)
        return
    if isinstance(value, float):
        raise CanonicalJSONError(f"floating-point numbers are not allowed at {path}")
    if isinstance(value, str):
        _check_string(value, path)
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_value(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalJSONError(f"object keys must be strings at {path}")
            _check_string(key, path)
            _validate_value(item, f"{path}.{key}")
        return
    raise CanonicalJSONError(f"unsupported value type at {path}: {type(value).__name__}")


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalJSONError(f"duplicate object key: {key!r}")
        result[key] = value
    return result


def _reject_float(text: str) -> Any:
    raise CanonicalJSONError(f"floating-point numbers are not allowed: {text}")


def _reject_constant(text: str) -> Any:
    raise CanonicalJSONError(f"non-finite numbers are not allowed: {text}")


# Familiar aliases for callers that prefer the standard json names.
loads = decode
dumps = dump
