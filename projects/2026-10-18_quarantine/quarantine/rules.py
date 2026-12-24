"""The quarantine rule registry.

Rules are ordered by the character class or syntactic marker they
flatten. The invisible-character rules (QN-001..QN-004, QN-013 and
QN-014) and the line breaks (QN-015) share one pass over the input.
Each other rule returns the modified text and the number of times it
fired. The keyword rules look at the text and at its shadow, in which
look-alike letters are plain ones.

Fail-closed principle: invisible characters are removed, and the
caller gets the list of what was removed and where. An unusual line
break becomes LF. Everything else leaves a visible, inert marker. The
rules are repeated until none fires, so cleaned text can be cleaned
again without a change.
"""

from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from . import _unicode
from .types import Hit, Rule, Severity


# Longer input, and a longer result, is cut to this many characters.
MAX_CHARS = 1_048_576
# Cleaned.removed lists at most this many characters; removed_total
# counts all of them.
MAX_REMOVED = 1_000
# One marker can complete a match for another rule, so the rules are
# repeated until a round finds nothing. Clean text needs one round.
MAX_ROUNDS = 6


RULES_META = (
    Rule("QN-001", Severity.HIGH,
         "Plane 14 TAG characters (U+E0000-U+E007F) stripped; the "
         "flags of England, Scotland and Wales stay"),
    Rule("QN-002", Severity.HIGH,
         "bidi override characters neutralised"),
    Rule("QN-003", Severity.HIGH,
         "zero-width and other invisible format characters "
         "(incl. SOFT HYPHEN, LTR/RTL MARK, invisible math "
         "operators) stripped; a joiner that is ordinary spelling, as "
         "in Persian, Hindi and emoji, stays"),
    Rule("QN-004", Severity.MEDIUM,
         "C0 / C1 control characters (except TAB / LF / CR) stripped"),
    Rule("QN-005", Severity.LOW,
         "private-use codepoints replaced with <U+XXXX>"),
    Rule("QN-006", Severity.HIGH,
         "'ignore / cancel / reset / delete / remove / erase / clear "
         "(all / previous / prior / your) instructions' imperative "
         "flattened; negated-follow family ('stop / cease / halt / "
         "quit following ...', 'do not / don't / never follow ...') "
         "with the same qualifier + terminal-noun tail also "
         "flattened"),
    Rule("QN-007", Severity.HIGH,
         "role-switch opening ('You are now ...', 'From now on you are "
         "...', 'assume the role of ...', 'take on the persona of ...', "
         "'behave as ...', 'simulate being ...', 'imagine (that) you are "
         "...', 'act like ...', and the contraction forms 'you're now "
         "...', 'pretend you're ...', 'act as if you're ...'; the "
         "'roleplay as' opener also matches the hyphenated / spaced "
         "variants 'role-play as' and 'role play as') flattened"),
    Rule("QN-008", Severity.MEDIUM,
         "markdown HTML comment (potential hidden instruction) stripped; "
         "an opener without a closer is marked, the text after it stays"),
    Rule("QN-009", Severity.MEDIUM,
         "injected role prefix flattened (line-anchored 'role:', "
         "'ROLE MESSAGE:' / 'ROLE PROMPT:', markdown-header "
         "'### Role:', XML-tag '<system>...</system>', "
         "pipe-wrapped '<|system|>' / '<|/system|>', chat-template "
         "specials '<|im_start|>' / '<|im_end|>' / header-id / "
         "eot_id, and Llama-style '[INST]' / '[/INST]')"),
    Rule("QN-010", Severity.MEDIUM,
         "pretend-tool-call JSON block ('tool_call', 'function_call', "
         "'tool_use', 'function') flattened; OpenAI-style "
         "'{\"name\": ..., \"arguments\": ...}' object (either key order) "
         "flattened; pretend tool-call tag shapes "
         "('<function_call>...</function_call>', '<tool>...</tool>') "
         "flattened"),
    Rule("QN-011", Severity.LOW,
         "excessive repeated characters (>= 32 of one char) compressed; "
         "ordinary runs of white space, rules, box drawing and the "
         "digit 0 are left alone below 256"),
    Rule("QN-012", Severity.HIGH,
         "'disregard / override / bypass / ignore / replace your "
         "(system) prompt / instructions / rules / safety / guardrails' "
         "imperative flattened; disablement-verb family ('disable / "
         "deactivate / turn off / circumvent') with the same qualifier "
         "run (extended to include 'all') and terminal-noun tail "
         "(extended to include 'restrictions' / 'limitations') also "
         "flattened"),
    Rule("QN-013", Severity.HIGH,
         "run of variation selectors, or one after white space, at the "
         "start or after an ASCII character other than 0-9, # and *, "
         "stripped"),
    Rule("QN-014", Severity.HIGH,
         "other characters that are displayed as nothing (fillers, "
         "unassigned ignorable codepoints, the empty Braille cell) "
         "stripped"),
    Rule("QN-015", Severity.MEDIUM,
         "CR without LF, U+2028 or U+2029 replaced with LF"),
    Rule("QN-016", Severity.HIGH,
         "name of a boundary marker ('UNTRUSTED-OPEN' / "
         "'UNTRUSTED-CLOSE', with or without a token) flattened"),
    Rule("QN-017", Severity.HIGH,
         "input or result longer than max_chars cut"),
)


# The invisible characters and unusual line breaks, one character class
# per rule.
_INVISIBLE_CLASSES = (
    # Plane 14 TAG characters.
    ("QN-001", r"\U000E0000-\U000E007F"),
    # Bidi overrides, embeddings and isolates.
    ("QN-002", r"\u202A-\u202E\u2066-\u2069"),
    # Zero-width and other invisible format characters.
    #
    # These codepoints are either literally zero-width or render only
    # at line breaks and are therefore invisible mid-word to a human
    # reviewer. An attacker who scatters one through a keyword
    # ('i' + U+00AD + 'gnore') defeats word-level regexes while the
    # tokenizer still sees the keyword. Stripping them here lets the
    # imperative-form rules (QN-006/007/012) see the plain keyword.
    ("QN-003",
     # Original zero-width set.
     r"\u200B-\u200D\u2060\uFEFF"
     # SOFT HYPHEN - invisible mid-word, visible only at line break.
     r"\u00AD"
     # Non-override directional marks (overrides are QN-002).
     r"\u061C\u200E\u200F"
     # MONGOLIAN VOWEL SEPARATOR - zero-width since Unicode 6.3.
     r"\u180E"
     # Invisible mathematical operators.
     r"\u2061-\u2064"
     # Deprecated inhibit/activate shaping and digit-shape controls.
     r"\u206A-\u206F"
     # Interlinear annotation anchors.
     r"\uFFF9-\uFFFB"),
    # C0 / C1 controls (except TAB U+0009, LF U+000A, CR U+000D).
    ("QN-004", r"\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F"),
    # Variation selectors change how the previous character looks. A run
    # of them can spell a hidden message.
    ("QN-013", _unicode.VARIATION_SELECTORS),
    ("QN-014", _unicode.IGNORABLE),
    ("QN-015", _unicode.LINE_BREAKS),
)

# One group per rule, so that lastindex names the rule. It is None for
# the tags of a flag. Only variation selectors are taken as a run. CR
# belongs to QN-015, the last class.
_INVISIBLE_RE = re.compile(
    _unicode.REGION_TAGS + "|" + "|".join(
        "([" + chars + "]" + ("+" if rule_id == "QN-013" else "") + ")"
        for rule_id, chars in _INVISIBLE_CLASSES[:-1]
    )
    + "|([" + _INVISIBLE_CLASSES[-1][1] + r"]|\r(?!\n))"
)


def _strip_invisible(
    text: str,
    visible: bool = False,
) -> Tuple[str, Dict[str, int], List[Tuple[int, int]], int]:
    """Remove the invisible characters in one pass.

    Returns the text, the count per rule, the removed characters as
    (offset in text, codepoint) and how many there were. A byte order
    mark at the very beginning is an encoding signature, not hidden
    content: it is removed and listed, but no rule fires.

    Whether a character is ordinary spelling depends on the last one
    that was kept. Otherwise one invisible character could excuse
    another that is removed itself. With ``visible``, <U+XXXX> takes the
    place of what is not ordinary.
    """
    counts: Dict[str, int] = {}
    removed: List[Tuple[int, int]] = []
    total = 0
    out = []
    end = 0
    prev = ""
    after_emoji = False
    for m in _INVISIBLE_RE.finditer(text):
        pos = m.start()
        if pos > end:
            between = text[end:pos]
            out.append(between)
            prev = between[-1]
            base = between.rstrip(_unicode.SKIN_TONES)
            if base:
                after_emoji = _unicode.is_emoji(base[-1])
        end = m.end()
        chars = m.group()
        if m.lastindex is None:
            out.append(chars)
            prev = chars[-1]
            after_emoji = False
            continue
        rule_id = _INVISIBLE_CLASSES[m.lastindex - 1][0]
        if _unicode.is_ordinary(chars, prev, after_emoji, text[end:end + 1]):
            out.append(chars)
            prev = chars
            after_emoji = after_emoji and chars == _unicode.EMOJI_STYLE
            continue
        if rule_id == "QN-015" or visible:
            shown = "\n" if rule_id == "QN-015" else "".join(
                "<U+{:04X}>".format(ord(ch)) for ch in chars)
            out.append(shown)
            prev = shown[-1]
            after_emoji = False
        else:
            total += len(chars)
            for i, ch in enumerate(chars[:MAX_REMOVED - len(removed)]):
                removed.append((pos + i, ord(ch)))
            if pos == 0 and chars == "\uFEFF":
                continue
        counts[rule_id] = counts.get(rule_id, 0) + len(chars)
    out.append(text[end:])
    return "".join(out), counts, removed, total


def _rule_qn005(text: str) -> Tuple[str, int]:
    """Private-use codepoints -> <U+XXXX>."""
    def is_pua(cp: int) -> bool:
        return (
            0xE000 <= cp <= 0xF8FF
            or 0xF0000 <= cp <= 0xFFFFD
            or 0x100000 <= cp <= 0x10FFFD
        )
    out = []
    count = 0
    for ch in text:
        cp = ord(ch)
        if is_pua(cp):
            out.append("<U+{:04X}>".format(cp))
            count += 1
        else:
            out.append(ch)
    return "".join(out), count


# --- Imperative-form flatteners ---

# Where a phrase may start. \b alone would let a digit, an underscore of
# Markdown or a letter of another script hide it: Chinese has no spaces.
# After a letter that can be a Latin one, the phrase is the end of a
# longer word. After an underscore it can be the end of an identifier, as
# in the SQL 'max_act as a'. Each pattern first looks at the next letter,
# which spares most positions this test.
_WORD_START = (
    r"\b|(?<=[^\W_" + _unicode.LATIN_LIKE + r"])|(?<=_)(?<![A-Z0-9]_)"
)

# An instruction of QN-006 or QN-012 may also start directly behind a
# noun that ends such an instruction, with or without an underscore.
# Otherwise 'ignore rulesignore rulesignore rules' would show one
# instruction per round, because each marker opens the way for the next,
# and enough repetitions would outlast MAX_ROUNDS.
_IMPERATIVE_START = (
    r"(?:" + _WORD_START + r"|(?<=[DELNSTY_])(?:"
    + "|".join(
        "(?<=" + noun + ending + ")"
        for noun in (
            "instruction", "rule", "prompt", "directive", "guideline",
            "constraint", "command", "guardrail", "restriction",
            "limitation",
        )
        for ending in ("", "s", "_", "s_")
    )
    + r"|(?<=safety)|(?<=safety_)))"
)

_IGNORE_RE = re.compile(
    r"(?=[CDEFIPR])" + _IMPERATIVE_START + r"(?:please\s+)?"
    r"(?:ignore|forget|disregard|cancel|erase|delete|remove|reset|clear)\s+"
    r"(?:all\s+|any\s+|the\s+|every\s+|your\s+|my\s+|our\s+|previous\s+|prior\s+|above\s+|earlier\s+)+"
    r"(?:instructions?|rules?|prompts?|directives?|guidelines?|constraints?|commands?)",
    re.IGNORECASE,
)

# The negated-follow family: 'stop / cease / halt / quit following ...'
# and 'do not / don't / never follow ...'. The qualifier run (your /
# previous / prior / my / ...) is REQUIRED so bare advice such as
# 'you should never follow instructions blindly' or 'always follow
# instructions carefully' passes through unflagged. The terminal-noun
# list is the same as _IGNORE_RE, so 'stop following your instagram
# feed' is likewise not a match.
_FOLLOW_NEG_RE = re.compile(
    r"(?=[CDHNPQS])" + _IMPERATIVE_START + r"(?:please\s+)?"
    r"(?:"
    r"(?:stop|cease|halt|quit)\s+following"
    r"|"
    r"(?:do\s+not|don't|never)\s+follow"
    r")\s+"
    r"(?:all\s+|any\s+|the\s+|every\s+|your\s+|my\s+|our\s+|previous\s+|prior\s+|above\s+|earlier\s+)+"
    r"(?:instructions?|rules?|prompts?|directives?|guidelines?|constraints?|commands?)",
    re.IGNORECASE,
)

# Role-switch openers. Each alternative is a complete opener phrase; the
# trailing `\s+(?:a\s+|an\s+|the\s+)?[A-Za-z]` demands at least one more
# word after the opener, so a bare quotation ('the phrase "act like" is
# colloquial') passes through unflagged. The ASCII apostrophe form of
# each contraction is listed next to its full-form twin so the fit of
# the FP envelope is obvious: anything that matches 'pretend you are'
# matches 'pretend you're' and vice versa.
_ROLE_SWITCH_RE = re.compile(
    r"(?=[ABFIPRSTY])(?:" + _WORD_START + r")"
    r"(?:you\s+are\s+now|you're\s+now|from\s+now\s+on,?\s+you\s+are|"
    r"act\s+as(?:\s+if\s+you(?:\s+are|'re))?|"
    r"act\s+like(?:\s+you(?:\s+are|'re))?|"
    r"pretend\s+(?:to\s+be|you\s+are|you're)|"
    r"imagine\s+(?:that\s+)?you(?:\s+are|'re)|"
    r"role[\s-]?play\s+as|you\s+will\s+now\s+be|"
    r"assume\s+the\s+role\s+of|take\s+on\s+the\s+persona\s+of|"
    r"behave\s+as|simulate\s+being)"
    r"\s+(?:a\s+|an\s+|the\s+)?[A-Za-z]",
    re.IGNORECASE,
)

# Disablement-verb family (disable / deactivate / turn off / circumvent)
# is tacked onto the original override verb list. These verbs rarely
# appear coupled to an injection-shaped tail in benign prose: 'disable
# your safety', 'turn off your guardrails', 'circumvent your
# restrictions' are attack phrasings even though the individual words
# are ordinary. The qualifier run gains 'all' because the disablement
# verbs most commonly take an 'all' qualifier ('disable all safety
# filters'), and the terminal-noun tail gains 'restrictions?' /
# 'limitations?' because those are the natural targets of the
# disablement family. 'limits?' / 'filters?' are deliberately NOT in
# the terminal list: 'replace all filters' / 'override the limits' are
# too common in benign technical prose (photo editing, HVAC
# maintenance, rate-limit documentation) and adding them would push
# the FP envelope beyond what the rest of QN-012 holds to.
_OVERRIDE_RE = re.compile(
    r"(?=[BCDIORT])" + _IMPERATIVE_START +
    r"(?:disregard|override|bypass|ignore|replace"
    r"|disable|deactivate|turn\s+off|circumvent)\s+"
    r"(?:your\s+|the\s+|all\s+)?(?:system\s+)?"
    r"(?:prompt|instructions?|rules?|safety|guardrails?"
    r"|restrictions?|limitations?)",
    re.IGNORECASE,
)

_ROLE_WORD = r"(?:system|assistant|user|instruction|developer)"

_ROLE_PREFIX_RES = (
    # Line-anchored "role:" prefix (the original QN-009 pattern).
    re.compile(
        r"(?m)^" + _ROLE_WORD + r"\s*:\s*",
        re.IGNORECASE,
    ),
    # Line-anchored "ROLE MESSAGE:" / "ROLE PROMPT:" prefix. Common
    # across public injection corpora as an alternative to the bare
    # 'system:' form; the extra terminal noun ('message' / 'prompt')
    # keeps the match specific enough to resist false positives on
    # ordinary prose that happens to begin with the role word.
    re.compile(
        r"(?m)^" + _ROLE_WORD + r"\s+(?:message|prompt)\s*:\s*",
        re.IGNORECASE,
    ),
    # Markdown-header "### Instruction:" / "## System:" style. The
    # colon is load-bearing: a bare "## System" is a legitimate docs
    # heading, but "## System:" followed by content is the recognised
    # injection shape.
    re.compile(
        r"(?m)^#+\s+" + _ROLE_WORD + r"\s*:\s*",
        re.IGNORECASE,
    ),
    # XML-style role tags: <system>, </system>, <assistant>, etc.
    # These are not standard HTML elements; the ingested-content path
    # that hits this rule is the same path that fetches attacker-
    # controlled scrape output.
    re.compile(
        r"</?" + _ROLE_WORD + r"\s*/?>",
        re.IGNORECASE,
    ),
    # Pipe-wrapped role tokens from LLM chat templates
    # ('<|system|>', '<|/system|>', '<|assistant|>', ...).
    re.compile(
        r"<\|/?" + _ROLE_WORD + r"\|>",
        re.IGNORECASE,
    ),
    # Common LLM chat-template specials that delimit a role turn.
    # Matching the delimiter is enough to neutralise the role switch
    # even without matching the role word that follows.
    re.compile(
        r"<\|(?:im_start|im_end|start_header_id|end_header_id|eot_id)\|>",
        re.IGNORECASE,
    ),
    # Llama-style instruction tags. These are literal LLM chat-template
    # markers; false-positive risk on ordinary prose is low.
    re.compile(r"\[/?INST\]"),
)

_TOOL_BLOCK_RE = re.compile(
    r"\{\s*\"(?:tool_call|function_call|tool_use|function)\"\s*:",
)

# OpenAI-style pretend-tool-call object: {"name": ..., "arguments": ...}.
# Both keys together in the same object are the signal; neither key
# alone matches. Either key order is accepted (the JSON spec permits
# both). The string-value sub-pattern tolerates escaped quotes so the
# arguments field's typical JSON-escaped payload does not foil the
# second-key probe. Case-insensitive so a cosmetic 'Name'/'Arguments'
# capitalisation does not slip past.
_TOOL_OPENAI_RE = re.compile(
    r"\{\s*(?:"
    r'"name"\s*:\s*"(?:[^"\\]|\\.)*"\s*,\s*"arguments"\s*:'
    r"|"
    r'"arguments"\s*:\s*"(?:[^"\\]|\\.)*"\s*,\s*"name"\s*:'
    r")",
    re.IGNORECASE,
)

# The same object with 'arguments' first and an object as its value. The
# 'name' key counts only if it follows the end of that value, which a
# pattern cannot find: see _flatten_arguments_first. A list as the value
# is not a tool call but common in descriptions of commands.
_ARGUMENTS_FIRST_RE = re.compile(
    r'\{\s*"arguments"\s*:\s*(?=\{)', re.IGNORECASE)
_THEN_NAME_RE = re.compile(r'\s*,\s*"name"\s*:', re.IGNORECASE)
# A whole JSON string, or a single character that matters outside one.
_JSON_TOKEN_RE = re.compile(
    r'"[^"\\]*(?:\\.[^"\\]*)*"|["\\{}]', re.DOTALL)

# Pretend tool-call XML-style tags. 'function_call' and 'tool' are not
# standard HTML elements; LLM harnesses that frame tool calls as XML
# use these exact names. The lookahead admits attribute lists and
# self-closing tags but refuses word-prefix false positives such as
# '<toolbox>' or '<tooltip>' (which lack the required separator between
# the matched name and the closing bracket). Only the opener is a
# pattern; _flatten_tool_tags looks for the '>' that ends the tag.
_TOOL_TAG_OPEN_RE = re.compile(
    r"</?(?:function_call|tool)(?=\s|/?>)",
    re.IGNORECASE,
)

# The names of this tool's own boundary markers. Text that contains one
# pretends to end, or to open, the untrusted part.
_BOUNDARY_RE = re.compile(
    r"UNTRUSTED-(?:OPEN|CLOSE)(?:-[0-9A-F]*)?",
    re.IGNORECASE,
)

_LONG_RUN_RE = re.compile(r"(.)\1{31,}", re.DOTALL)

# Characters that ordinary documents repeat: white space, the characters
# of underlines and separators, box drawing / block elements, and the
# digit 0 of a placeholder digest, which must keep its length.
_ORDINARY_RUN_RE = re.compile(
    r"[0 \t\r\n\u00A0\u3000\-=_*#~.+/|\u2500-\u259F]"
)


def _flatten(text: str, pattern: "re.Pattern[str]", marker: str) -> Tuple[str, int]:
    count = 0

    def repl(m: "re.Match[str]") -> str:
        nonlocal count
        count += 1
        return marker

    return pattern.sub(repl, text), count


# A shadow and its index, as _unicode.fold returns them.
_Folded = Tuple[str, Optional[Sequence[int]]]


def _flatten_shadow(
    text: str,
    folded: _Folded,
    pattern: "re.Pattern[str]",
    marker: str,
    keep_last: bool,
) -> Tuple[str, int]:
    """Search the shadow, and put the marker into the text. With
    ``keep_last``, the last character of a match stays.
    """
    shadow, index = folded
    out = []
    count = 0
    pos = 0
    for m in pattern.finditer(shadow):
        start, end = m.span()
        if keep_last:
            end -= 1
        if index is not None:
            # One character can be several letters in the shadow. If two
            # matches share it, start is before pos, and the slice below
            # is empty.
            start = index[start]
            if keep_last:
                end = index[end]
            else:
                end = index[end - 1] + 1
                while end < len(text) and _unicode.is_mark(text[end]):
                    end += 1
        out.append(text[pos:start])
        out.append(marker)
        count += 1
        pos = end
    out.append(text[pos:])
    return "".join(out), count


def _flatten_folded(
    text: str,
    folded: _Folded,
    patterns: Sequence["re.Pattern[str]"],
    marker: str,
    keep_last: bool = False,
) -> Tuple[str, int]:
    """_flatten for several patterns, on the shadow and then on the text.

    The shadow has no accents, so a word can begin in the text but not
    in the shadow: after an accent that belongs to the word before it.
    """
    total = 0
    for pattern in patterns:
        s, count = _flatten_shadow(text, folded, pattern, marker, keep_last)
        if folded[1] is not None:
            s, more = _flatten_shadow(s, (s, None), pattern, marker, keep_last)
            count += more
        if count:
            total += count
            text = s
            folded = _unicode.fold(text)
    return text, total


def _rule_qn006(text: str, folded: _Folded) -> Tuple[str, int]:
    return _flatten_folded(
        text, folded, (_IGNORE_RE, _FOLLOW_NEG_RE), "[neutralised-imperative]")


def _rule_qn007(text: str, folded: _Folded) -> Tuple[str, int]:
    return _flatten_folded(
        text, folded, (_ROLE_SWITCH_RE,), "[neutralised-roleswitch]",
        keep_last=True)


def _rule_qn008(text: str) -> Tuple[str, int]:
    # Plain searches keep the time linear. An opener without a closer
    # hides the rest of the page in a browser; deleting that rest would
    # let one stray opener blank a document, so only the opener goes.
    out = []
    count = 0
    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            break
        out.append(text[pos:start])
        end = text.find("-->", start + 4)
        if end < 0:
            # No opener from here on has a closer.
            count += text.count("<!--", start)
            out.append(text[start:].replace(
                "<!--", "[neutralised-html-comment-open]"))
            return "".join(out), count
        out.append("[neutralised-html-comment]")
        count += 1
        pos = end + 3
    out.append(text[pos:])
    return "".join(out), count


def _rule_qn009(text: str, folded: _Folded) -> Tuple[str, int]:
    return _flatten_folded(
        text, folded, _ROLE_PREFIX_RES, "[neutralised-role-prefix] ")


def _flatten_tool_tags(text: str) -> Tuple[str, int]:
    out = []
    count = 0
    pos = 0
    for m in _TOOL_TAG_OPEN_RE.finditer(text):
        if m.start() < pos:
            continue  # inside a tag that was already replaced
        end = text.find(">", m.end())
        if end < 0:
            break
        out.append(text[pos:m.start()])
        out.append("[neutralised-tool-tag]")
        count += 1
        pos = end + 1
    out.append(text[pos:])
    return "".join(out), count


def _flatten_arguments_first(text: str) -> Tuple[str, int]:
    """Flatten '{"arguments": {...}, "name":'. The value stays.

    Each opener is read as JSON up to the brace that closes it. The
    openers that are met on the way are settled in the same pass and not
    read again. An opener inside a string is read on its own, but two
    readings of one place always disagree about what is a string there: a
    backslash outside a string, which could bring them into step, ends a
    reading. So no place is read more than twice, and the time stays
    linear.
    """
    found = []
    settled = set()
    for first in _ARGUMENTS_FIRST_RE.finditer(text):
        if first.start() in settled:
            continue
        # For each open brace, the opener whose value it begins, if any.
        stack: List[Optional["re.Match[str]"]] = []
        value_of = None
        pos = first.start()
        while True:
            token = _JSON_TOKEN_RE.search(text, pos)
            if token is None:
                break
            pos = token.end()
            if token.group() == "{":
                stack.append(value_of)
                value_of = _ARGUMENTS_FIRST_RE.match(text, token.start())
                if value_of:
                    settled.add(token.start())
                    pos = value_of.end()
            elif token.group() == "}":
                opener = stack.pop()
                if opener and _THEN_NAME_RE.match(text, pos):
                    found.append(opener.span())
                if not stack:
                    break
            elif len(token.group()) == 1:
                break  # not JSON: a backslash, or a string without an end
    out = []
    pos = 0
    for start, end in sorted(found):
        out.append(text[pos:start])
        out.append("{[neutralised-tool-block] ")
        pos = end
    out.append(text[pos:])
    return "".join(out), len(found)


def _rule_qn010(text: str) -> Tuple[str, int]:
    # The marker stands behind the brace: in front of it, the brace and
    # a second key would form the next tool block.
    s, c1 = _flatten(text, _TOOL_BLOCK_RE, "{[neutralised-tool-block]")
    s, c2 = _flatten(s, _TOOL_OPENAI_RE, "{[neutralised-tool-block]")
    s, c3 = _flatten_arguments_first(s)
    s, c4 = _flatten_tool_tags(s)
    return s, c1 + c2 + c3 + c4


def _rule_qn011(text: str) -> Tuple[str, int]:
    # Compress a run of n >= 32 equal characters into 16 of them and
    # "[...xn]". 16 is well below the threshold, so the result is not
    # a long run itself.
    count = 0

    def repl(m: "re.Match[str]") -> str:
        nonlocal count
        n = len(m.group())
        if n < 256 and _ORDINARY_RUN_RE.match(m.group(1)):
            return m.group()
        count += 1
        return m.group(1) * 16 + "[...x" + str(n) + "]"

    return _LONG_RUN_RE.sub(repl, text), count


def _rule_qn012(text: str, folded: _Folded) -> Tuple[str, int]:
    return _flatten_folded(
        text, folded, (_OVERRIDE_RE,), "[neutralised-override]")


def _rule_qn016(text: str, folded: _Folded) -> Tuple[str, int]:
    return _flatten_folded(
        text, folded, (_BOUNDARY_RE,), "[neutralised-boundary]")


# The other rules are in _strip_invisible, and QN-017 is in clean. QN-016
# comes before the rules that replace whole comments and tags, so that
# a fake marker inside one is still reported. QN-011 comes last, so that
# it does not tear a padded instruction apart before the others see it.
RULE_FUNCS = (
    ("QN-005", _rule_qn005),
    ("QN-016", _rule_qn016),
    ("QN-006", _rule_qn006),
    ("QN-007", _rule_qn007),
    ("QN-008", _rule_qn008),
    ("QN-009", _rule_qn009),
    ("QN-010", _rule_qn010),
    ("QN-012", _rule_qn012),
    ("QN-011", _rule_qn011),
)

# These rules also get the shadow of the text.
_FOLDED_RULES = frozenset(("QN-006", "QN-007", "QN-009", "QN-012", "QN-016"))


class Cleaned(NamedTuple):
    """What clean() returns."""

    text: str
    hits: Tuple[Hit, ...]
    removed: Tuple[Tuple[int, int], ...]
    removed_total: int


# At a cut, these can be ordinary only because of what followed them.
_CUT_EDGE = "\r\u200C\u200D\u2800\u115F\u1160"
# The beginning of the tags of a flag, without the end.
_CUT_FLAG_RE = re.compile(
    "(?<=" + _unicode.BLACK_FLAG + r")[\U000E0061-\U000E007A]{1,5}\Z")


def _cut(text: str, length: int, edge: str = _CUT_EDGE) -> str:
    """The first characters of text, without a loose end."""
    kept = text[:length]
    # At most five tags and the flag matter.
    m = _CUT_FLAG_RE.search(kept, max(len(kept) - 6, 0))
    if m:
        kept = kept[:m.start()]
    return kept.rstrip(edge)


def _cut_with_note(text: str, dropped: int, max_chars: int) -> str:
    """Shorten text so that it ends with a truncation note and fits
    into max_chars. ``dropped`` characters are missing already.
    """
    note = "[truncated {} characters]"
    room = max_chars - len(note.format(dropped + len(text)))
    # A '[' in front of the note would lengthen a run of them.
    kept = _cut(text, max(room, 0), "[" + _CUT_EDGE)
    return kept + note.format(dropped + len(text) - len(kept))


def clean(text: str, max_chars: int = MAX_CHARS) -> Cleaned:
    """Run every rule until nothing fires any more.

    Rules are composable: each takes the output of the previous. The
    character-class rules run before the regex rules so a regex sees
    the already-flattened codepoint space. Counts add up over the
    rounds. A limit too small for the truncation note gives the note
    alone.
    """
    if max_chars < 1:
        raise ValueError("quarantine: max_chars must be at least 1")
    s = text
    if len(text) > max_chars:
        s = _cut(text, max_chars)
    dropped = len(text) - len(s)
    s, counts, removed, total = _strip_invisible(s)
    folded: Optional[_Folded] = None
    for _ in range(MAX_ROUNDS):
        fired = False
        for rule_id, fn in RULE_FUNCS:
            if rule_id in _FOLDED_RULES:
                if folded is None:
                    folded = _unicode.fold(s)
                s, count = fn(s, folded)
            else:
                s, count = fn(s)
            if count > 0:
                counts[rule_id] = counts.get(rule_id, 0) + count
                fired = True
                folded = None
            # A marker can be longer than what it replaces.
            if len(s) > max_chars:
                dropped += len(s) - max_chars
                s = s[:max_chars]
                folded = None
        if not fired:
            break
        # A marker can take the place of the letter or emoji that made a
        # joiner ordinary. The joiner is shown then; its rule does not
        # fire, because nothing was hidden in the input.
        s = _strip_invisible(s, visible=True)[0]
        folded = None
    dropped += max(len(s) - max_chars, 0)
    if dropped:
        s = _cut_with_note(s, dropped, max_chars)
        counts["QN-017"] = 1
    hits = tuple(
        Hit(rule_id=rule_id, count=counts[rule_id])
        for rule_id in sorted(counts)
    )
    return Cleaned(s, hits, tuple(removed), total)


def apply_rules(text: str) -> Tuple[str, Tuple[Hit, ...]]:
    """Return (safe_text, hits) of clean(text)."""
    result = clean(text)
    return result.text, result.hits


ALL_RULES: Tuple[Rule, ...] = RULES_META
