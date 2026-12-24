"""json.loads / json.load that refuse hostile nesting the same way on every interpreter."""
from __future__ import annotations

import json
import re

MAX_DEPTH = 256
_TOKEN = re.compile(r'"[^"]*"?|[\[\]{}]')


def check_depth(text, limit=MAX_DEPTH):
    """Raise json.JSONDecodeError at the first bracket nested deeper than ``limit``."""
    plain = text
    if "\\" in text:
        # Without escapes every quote begins or ends a string. The length stays the same.
        plain = text.replace("\\\\", "__").replace('\\"', "__")
    depth = 0
    for m in _TOKEN.finditer(plain):
        c = plain[m.start()]
        if c == "[" or c == "{":
            depth += 1
            if depth > limit:
                raise json.JSONDecodeError("nesting deeper than %d levels" % limit, text, m.start())
        elif c == "]" or c == "}":
            depth -= 1


def loads(text, **kw):
    if isinstance(text, (bytes, bytearray)):  # as json.loads() does it
        text = text.decode(json.detect_encoding(text), "surrogatepass")
    check_depth(text)
    return json.loads(text, **kw)


def load(fh, **kw):
    return loads(fh.read(), **kw)
