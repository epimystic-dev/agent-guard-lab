"""Strict JSON, one canonical form for comparing, and safe text for a console."""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from typing import Any, Dict, Iterable, List, Tuple, Union

MAX_DEPTH = 100
MAX_ITEMS = 1000000
MAX_DIGITS = 400


class BadValue(ValueError):
    """The bytes or the value cannot be used; the message says why."""


def decode(data: bytes) -> str:
    """Bytes to text. UTF-8 with or without a mark, UTF-16 with a mark; everything else is refused."""
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        raise BadValue("the file is UTF-32, which is not supported")
    marked = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    try:
        text = data.decode("utf-16" if marked else "utf-8-sig")
    except UnicodeDecodeError as e:
        raise BadValue("the file is not valid %s text (byte %d)" % ("UTF-16" if marked else "UTF-8", e.start))
    if "\x00" in text:
        raise BadValue("the file contains NUL characters: it is binary, or UTF-16 without a byte-order mark")
    return text


def _pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise BadValue("the key %s appears twice in one object" % json.dumps(cut(key, 60)))
        out[key] = value
    return out


def _constant(name: str) -> Any:
    raise BadValue("%s is not a JSON number" % name)


def _check_digits(text: str) -> None:
    if len(text) > MAX_DIGITS and sum(c.isdigit() for c in text) > MAX_DIGITS:
        raise BadValue("a number has more than %d digits" % MAX_DIGITS)


def _int(text: str) -> int:
    _check_digits(text)
    return int(text)


def _decimal(text: str) -> Union[int, float]:
    """A number with a point or an exponent, exactly as written; one that would have to be rounded is refused."""
    _check_digits(text)
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise BadValue("the number %s is too large" % cut(text, 40))
    try:
        exact = Decimal(text)
    except ArithmeticError:           # the exponent has more digits than Decimal takes
        exact = None
    if exact is not None and abs(value) >= 2 ** 53 and int(exact) == exact:
        return int(exact)             # a float would round it
    if exact != Decimal(repr(value)):
        raise BadValue("the number %s would turn into %r as a 64-bit float" % (cut(text, 40), value))
    return value


def loads_strict(text: str, max_depth: int = MAX_DEPTH) -> Any:
    """Parse JSON. Duplicate keys, NaN, Infinity, huge numbers and deep nesting are refused."""
    try:
        value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant,
                           parse_int=_int, parse_float=_decimal)
    except json.JSONDecodeError as e:
        raise BadValue("not valid JSON: %s (line %d, column %d)" % (e.msg, e.lineno, e.colno))
    except RecursionError:
        raise BadValue("the JSON is nested too deeply")
    _check_size(value, max_depth)
    return value


def _check_size(value: Any, max_depth: int) -> None:
    """Without recursion, so that a deep or circular value is an answer and not a crash."""
    stack, seen = [(value, 1)], 0
    while stack:
        item, depth = stack.pop()
        seen += 1
        if seen > MAX_ITEMS:
            raise BadValue("more than %d values" % MAX_ITEMS)
        if isinstance(item, (dict, list, tuple)):
            if depth > max_depth:
                raise BadValue("nested deeper than %d levels" % max_depth)
            for child in (item.values() if isinstance(item, dict) else item):
                stack.append((child, depth + 1))


def _clean(value: Any) -> Any:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        if abs(value) >= 10 ** MAX_DIGITS:
            raise BadValue("a number has more than %d digits" % MAX_DIGITS)
        return int(value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise BadValue("NaN and Infinity cannot be compared or stored")
        number = _decimal(float.__repr__(value))
        return int(number) if number == int(number) else number
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise BadValue("the keys of an object must be text, not %s" % type(key).__name__)
        return {key: _clean(v) for key, v in value.items()}
    raise BadValue("%s is not a JSON value" % type(value).__name__)


def canonical(value: Any) -> str:
    """The one text form used for every comparison.

    true is not 1, and "80" is not 80; 80 and 80.0 are equal.
    """
    _check_size(value, MAX_DEPTH)
    return json.dumps(_clean(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def show(text: str) -> str:
    """Printable ASCII stays; everything else becomes <U+XXXX>."""
    return "".join(c if " " <= c <= "~" else "<U+%04X>" % ord(c) for c in text)


def show_lines(lines: Iterable[str]) -> str:
    return "\n".join(show(line) for line in lines)


def cut(text: str, limit: int) -> str:
    """Shorten, and say so."""
    if len(text) <= limit:
        return text
    return text[:limit] + "... (cut, %d characters in all)" % len(text)


def told(error: BaseException) -> str:
    """The type and the message of an error, without the path that an OSError repeats."""
    try:
        text = str(getattr(error, "strerror", None) or error)
    except Exception:  # noqa: BLE001 - an error may be unable to describe itself
        text = ""
    return type(error).__name__ + (": " + text if text else "")
