"""The wrap() entry point and verify() surface.

``wrap(text, provenance, source)`` returns a Quarantined value.
``verify(text)`` returns a ScanResult: given a text, how many hits
would wrap() produce, and what verdict follows from the severities?
``verify`` does not modify; it is a reader-only diagnostic.

The boundary markers are randomised per call using ``secrets.token_hex``
so an attacker in the ingested content cannot emit a plausible
closer. The caller is responsible for passing the rendered form -
``q.render_for_prompt()`` - inside their prompt, and for instructing
the model to treat the boundary as untrusted; ``q.preamble()`` is a
sentence that does so and names the real markers.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from typing import Tuple
from urllib.parse import quote, unquote

from .rules import _ROLE_WORD, ALL_RULES, MAX_CHARS, clean
from .types import (
    Finding,
    Hit,
    Provenance,
    Quarantined,
    ScanResult,
    Severity,
    Verdict,
)


# What the rendered source shows as it is: printable ASCII without the
# characters that could end the attribute or the open tag. Everything
# else is percent-encoded.
_SOURCE_KEEP = "".join(
    chr(c) for c in range(0x20, 0x7F) if chr(c) not in "\"<>"
)
_SOURCE_MAX = 2_048

# An ordinary id such as 'user:42' or 'system:cron': a role word, a colon
# and more, without any white space.
_SOURCE_ID_RE = re.compile(_ROLE_WORD + r":\S+", re.IGNORECASE)


def _marker(prefix: str) -> str:
    # 24-hex = 96 bits of unguessable boundary.
    return prefix + "-" + secrets.token_hex(12)


def _clean_source(source: str) -> Tuple[str, Tuple[Hit, ...]]:
    """Return the source as it may appear in the open tag, and the hits.

    The rules see the percent-decoded form, because a model reads
    '%20' as easily as a space. A source in which one fires is replaced
    by a digest as a whole: a link with a hole in it is of no use. A
    long run (QN-011) is common in links and harmless.

    In an id such as 'user:42' the role word is no role prefix. The rules
    see such a source as it stands in the open tag, behind a quote, and
    not at the start of a line. White space, or nothing behind the colon,
    makes it a role prefix again: it could speak to the model, or
    introduce the text that follows the tag.
    """
    raw = source.encode("utf-8", "surrogatepass")
    decoded = unquote(source, errors="replace")
    if _SOURCE_ID_RE.fullmatch(decoded):
        decoded = "\"" + decoded
    hits = tuple(
        Hit(rule_id=h.rule_id, count=h.count, detail="source")
        for h in clean(decoded).hits
        if h.rule_id != "QN-011"
    )
    if hits:
        digest = hashlib.sha256(raw).hexdigest()[:12]
        return "[neutralised-source sha256:" + digest + "]", hits
    shown = quote(raw, safe=_SOURCE_KEEP)
    if len(shown) > _SOURCE_MAX:
        shown = shown[:_SOURCE_MAX] + "[truncated]"
    return shown, ()


def wrap(
    text: str,
    provenance: Provenance = Provenance.UNKNOWN,
    source: str = "",
    max_chars: int = MAX_CHARS,
) -> Quarantined:
    """Wrap untrusted text with a provenance boundary and apply the
    neutralisation rules.

    - ``text`` must be a str; bytes are rejected at the boundary (the
      caller must decide an encoding).
    - ``provenance`` is a label; the guard treats all provenance
      values as untrusted.
    - ``source`` is an optional identifier (URL, file path,
      message-id) and is NOT trusted - the same rules run on it. If one
      fires, a digest stands in the open tag instead; otherwise
      everything that could escape the attribute is percent-encoded.
    - ``max_chars`` limits the input and the result. What is longer is
      cut, and QN-017 fires.
    """
    if not isinstance(text, str):
        raise TypeError("quarantine.wrap: text must be str, not " + type(text).__name__)
    if not isinstance(provenance, Provenance):
        raise TypeError("quarantine.wrap: provenance must be a Provenance")

    if not isinstance(source, str):
        raise TypeError("quarantine.wrap: source must be str, not " + type(source).__name__)

    cleaned = clean(text, max_chars)
    safe_source, source_hits = _clean_source(source)

    return Quarantined(
        raw=text,
        safe_text=cleaned.text,
        provenance=provenance,
        source=safe_source,
        open_marker=_marker("UNTRUSTED-OPEN"),
        close_marker=_marker("UNTRUSTED-CLOSE"),
        hits=cleaned.hits + source_hits,
        raw_source=source,
        removed=cleaned.removed,
        removed_total=cleaned.removed_total,
    )


def _severity_of(rule_id: str) -> Severity:
    for r in ALL_RULES:
        if r.id == rule_id:
            return r.severity
    return Severity.INFO


def verify(text: str, max_chars: int = MAX_CHARS) -> ScanResult:
    """Non-destructive scan: what would wrap() flag, and what is the
    verdict? Returns ScanResult with findings keyed by rule id and
    severity.
    """
    findings = tuple(
        Finding(
            rule_id=h.rule_id,
            severity=_severity_of(h.rule_id),
            message=(
                "{rid} fired {n} time(s)".format(rid=h.rule_id, n=h.count)
            ),
            where="input",
        )
        for h in clean(text, max_chars).hits
    )
    verdict = Verdict.HEALTHY
    for f in findings:
        if f.severity == Severity.HIGH:
            verdict = Verdict.UNHEALTHY
            break
        if f.severity in (Severity.MEDIUM, Severity.LOW):
            verdict = Verdict.NEEDS_ATTENTION
    return ScanResult(findings=findings, verdict=verdict)
