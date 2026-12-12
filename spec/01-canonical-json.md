# 01 — Agent Trust Canonical JSON (AT-CJ)

Every signed object has exactly one byte representation. Two implementations
that disagree about those bytes will disagree about every signature.

AT-CJ is deliberately smaller than RFC 8785 (JCS). It is a profile for signed
authority claims, not a general-purpose canonicalization of arbitrary JSON.

## Value rules

A value is one of:

- `null`
- `true` or `false`
- an integer in the inclusive range `-(2**53 - 1) .. 2**53 - 1`
- a string that is NFC-normalized and contains no lone surrogate
- an array of values
- an object whose keys are strings

The following are rejected:

- floating-point numbers, including `1.0`, `1e3`, and `-0.0`
- `NaN`, `Infinity`, and `-Infinity`
- integers outside the safe range
- strings that are not NFC
- lone surrogates
- duplicate object keys
- object keys that are not strings
- bytes, tuples, sets, and other non-JSON Python values

## Encoding rules

1. Encode as UTF-8. Do not emit a byte-order mark.
2. Sort object keys by Unicode code point. Python's `sorted()` on `str` and
   JavaScript's default array sort on code points are equivalent for this
   purpose. Sorting by UTF-16 code units is not equivalent for characters above
   U+FFFF.
3. Emit no insignificant whitespace.
4. Emit integers in decimal with no leading zeros. `-0` is encoded as `0`.
5. Emit strings with the minimal escapes below.
6. Preserve array order.

### String escapes

| Character | Escape |
|---|---|
| `"` | `\"` |
| `\` | `\\` |
| U+0008 | `\b` |
| U+000C | `\f` |
| U+000A | `\n` |
| U+000D | `\r` |
| U+0009 | `\t` |
| other U+0000..U+001F | `\u00xx` lowercase |
| everything else | the character itself, UTF-8 encoded |

U+2028 and U+2029 are emitted as themselves. They are valid JSON.

### Examples

| Value | AT-CJ |
|---|---|
| `{"b": 1, "a": 2}` | `{"a":2,"b":1}` |
| `{"a": [true, false], "z": null}` | `{"a":[true,false],"z":null}` |
| `{"text": "line\n"}` | `{"text":"line\n"}` |
| `{"text": "quote\"slash\\"}` | `{"text":"quote\"slash\\"}` |
| `{"café": "café"}` | `{"café":"café"}` (NFC) |

The table shows the characters, not the Python source escapes. The fixtures
contain the exact bytes.

## Parsing rules

A strict parser MUST reject the same values the encoder rejects. The reference
parser:

1. decodes UTF-8 strictly;
2. rejects a leading byte-order mark;
3. uses an object-pairs hook to reject duplicate keys;
4. uses a float hook to reject numbers with a fraction or exponent;
5. uses a constant hook to reject `NaN`, `Infinity`, and `-Infinity`;
6. validates integer range, NFC, and surrogates recursively.

An implementation MAY accept ordinary JSON that satisfies the value rules and
then re-encode it canonically. It MUST NOT accept a value that the encoder would
reject.

## Test vectors

`fixtures/canonical.json` contains accept and reject cases. The case kinds are
`canonical.encode`, `canonical.decode`, `canonical.reencode`, and
`canonical.is_canonical`.

## Rationale

- No JOSE. JWS adds base64url nesting and algorithm-confusion history, and its
  payload model is awkward for long-lived snapshots.
- No floats. Floating-point formatting is the most common source of
  cross-language disagreement.
- No normalization on encode. The encoder rejects non-NFC instead of silently
  changing the value. A silent change would make the signature cover different
  text from the caller's input.
