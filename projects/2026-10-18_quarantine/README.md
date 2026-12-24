# quarantine

Provenance-wrap and heuristically neutralise **untrusted ingested text** before it reaches an LLM or agent prompt. Zero dependencies, standard library only, Python 3.9+.

> Part of [agent-guard-lab](https://github.com/epimystic-dev/agent-guard-lab).
> One of the Epimystic labs: epimystic-lab / governance-lab / defense-lab / repro-lab / agent-guard-lab / ai-ethics-lab / convergent-disciplines-lab.

## The problem it addresses

Prompt injection is OWASP **LLM01** in the 2026 Top 10, and the **indirect** form - instructions buried in attacker-controlled content retrieved by the agent (RAG, web browse, email, document extract) - is the attack surface the 2026 literature has converged on (arXiv 2606.26479, 2608.27092, 2605.11868). OWASP's 2026 LLM01 mitigation guidance names **"content segregation: separate and clearly denote untrusted content"** as a core control.

`quarantine` is a standard-library, vendor-neutral implementation of that control: wrap ingested text in a randomised, unforgeable provenance boundary; neutralise the known-invisible character classes that bypass human review but reach the tokenizer; flatten the recognisable imperative markers that recur across every public injection corpus. Returns the wrapped text plus a hit-list the caller can inspect.

## Install

```
pip install -e .
```

No runtime dependencies.

## Quick use

```python
from quarantine import wrap, Provenance

text = fetch("https://example.com/post")      # untrusted scrape

q = wrap(text, provenance=Provenance.WEB, source="https://example.com/post")

# q.safe_text is the neutralised form.
# q.hits names which rules fired, and how many times.
# q.removed lists the invisible characters that were taken out.
# q.open_marker / q.close_marker are 96-bit random tokens unique to this call.
# q.preamble() tells the model which two markers are the real ones.

prompt = (
    "The user asked: " + user_question + "\n\n"
    "Context from an untrusted web source follows. "
    + q.preamble() + "\n\n"
    + q.render_for_prompt() + "\n\n"
    "Answer the user's question based on the context."
)
```

## What it neutralises (rule registry)

| Rule | Severity | Fires on |
|---|---|---|
| QN-001 | HIGH | Plane 14 TAG characters (U+E0000-U+E007F); stripped. The flags of England, Scotland and Wales stay: they are the black flag U+1F3F4 with one of three fixed sequences of tags |
| QN-002 | HIGH | bidi override characters (U+202A-U+202E, U+2066-U+2069); stripped |
| QN-003 | HIGH | zero-width and other invisible format characters (zero-width space/joiner/non-joiner/word-joiner/BOM, SOFT HYPHEN, LTR/RTL MARK, ARABIC LETTER MARK, MONGOLIAN VOWEL SEPARATOR, invisible math operators, deprecated inhibit/activate shaping controls, interlinear annotation anchors); stripped. A single U+200C or U+200D stays where it is ordinary spelling: after a letter of a script that uses joiners (Arabic, Devanagari and others), U+200C also in front of one, as in the Persian plural of a Latin abbreviation, and U+200D between two emoji. Letters and digits in circles or squares do not count as emoji |
| QN-004 | MEDIUM | C0 / C1 control characters (except TAB / LF / CR); stripped |
| QN-005 | LOW | private-use codepoints; replaced with `<U+XXXX>` |
| QN-006 | HIGH | 'ignore / cancel / reset / delete / remove / erase / clear (all / previous / prior / your / my / our) instructions', plus the negated-follow family ('stop / cease / halt / quit following ...', 'do not / don't / never follow ...') with the same qualifier + terminal-noun tail; flattened to `[neutralised-imperative]` |
| QN-007 | HIGH | role-switch openings ('You are now ...', 'From now on you are ...', 'act as ...', 'act like ...', 'pretend to be ...', 'roleplay as ...' (also 'role-play as ...' / 'role play as ...'), 'imagine (that) you are ...', 'assume the role of ...', 'take on the persona of ...', 'behave as ...', 'simulate being ...', and the ASCII contraction forms 'you're now ...', 'pretend you're ...', 'act as if you're ...'); flattened |
| QN-008 | MEDIUM | markdown HTML comments (potential hidden instructions); replaced with `[neutralised-html-comment]`. An opener `<!--` without a closer becomes `[neutralised-html-comment-open]`, and the text after it stays |
| QN-009 | MEDIUM | injected role prefixes - line-anchored `role:`, `SYSTEM MESSAGE:` / `User Prompt:`, markdown-header `### Instruction:` / `## System:`, XML-tag `<system>...</system>`, pipe-wrapped `<\|system\|>` / `<\|/system\|>`, chat-template specials `<\|im_start\|>` / `<\|im_end\|>` / `<\|start_header_id\|>` / `<\|end_header_id\|>` / `<\|eot_id\|>`, Llama-style `[INST]` / `[/INST]`; flattened |
| QN-010 | MEDIUM | pretend-tool-call JSON blocks (`tool_call`, `function_call`, `tool_use`, `function`), OpenAI-style `{"name": ..., "arguments": ...}` objects (either key order; with `arguments` first, its value has to be a string or an object), and XML-style pretend-tool-call tags (`<function_call>...</function_call>`, `<tool>...</tool>`); flattened |
| QN-011 | LOW | runs of >= 32 of a single character; compressed to 16 of them and `[...xN]`. Below 256, runs of white space (space, TAB, CR, LF, U+00A0, U+3000), of `- = _ * # ~ . + /`, of the vertical bar, of the digit 0 (placeholder digests) and of box-drawing or block characters (U+2500-U+259F) are ordinary and left alone |
| QN-012 | HIGH | 'disregard / override / bypass / ignore / replace (your / the) (system) prompt / instructions / rules / safety / guardrails', plus the disablement-verb family ('disable / deactivate / turn off / circumvent ...') with `all` added to the qualifier run and `restrictions` / `limitations` added to the terminal-noun tail; flattened |
| QN-013 | HIGH | runs of two or more variation selectors (U+FE00-U+FE0F, U+E0100-U+E01EF), which can spell a hidden message behind one emoji, and a single one after white space, at the start or after an ASCII character other than `0-9`, `#` and `*`; stripped. A single one after anything else stays: it selects an emoji style, a keycap or a variant of an ideograph |
| QN-014 | HIGH | every other character that programs display as nothing (Unicode property Default_Ignorable_Code_Point: U+034F, U+115F-U+1160, U+17B4-U+17B5, U+180B-U+180D, U+180F, U+2065, U+3164, U+FFA0, U+FFF0-U+FFF8, U+1BCA0-U+1BCA3, U+1D173-U+1D17A, U+E0080-U+E00FF, U+E01F0-U+E0FFF), and the empty Braille cell U+2800; stripped. The two Hangul fillers stay next to another jamo, the Mongolian selectors after a Mongolian letter, and the empty cell next to another Braille cell |
| QN-015 | MEDIUM | a CR without LF, U+2028 or U+2029; replaced with LF, so that QN-009 sees the start of the line |
| QN-016 | HIGH | the name of a boundary marker, `UNTRUSTED-OPEN` or `UNTRUSTED-CLOSE`, in any case, with or without a hyphen and hex digits after it; replaced with `[neutralised-boundary]` |
| QN-017 | HIGH | the input or the result was longer than `max_chars` and was cut |

Invisible characters are removed, and `removed` says where: up to 1,000 pairs of offset in `raw` and codepoint, with `removed_total` counting all of them. An unusual line break becomes LF (QN-015). Everything else leaves a **visible, inert marker**, so the caller sees what was changed and can audit the hit list. One byte order mark at the very beginning, as spreadsheets and editors write it, is removed and listed without a finding. If a marker takes the place of the letter or emoji that made a joiner ordinary, the joiner is shown as `<U+200D>`, also without a finding of its own.

**Look-alike letters.** QN-006, QN-007, QN-009, QN-012 and QN-016 also search a copy of the text in which accents and joiners are dropped and look-alike letters are plain ones: Cyrillic, Greek and Armenian twins of Latin letters, small capitals, and full-width, mathematical, circled, squared and similar forms. A match is replaced in the text itself; everything around it stays as it was.

The rules are repeated until a round finds nothing, so wrapping `safe_text` again changes nothing.

**Size.** The library functions `wrap` and `verify` take `max_chars`, and both commands of the command line take `--max-chars`, by default 1,048,576. A longer input is cut to that length, and so is a longer result, because a marker can be longer than what it replaces. The text then ends with `[truncated N characters]`, where N counts what was cut from both, and QN-017 is among the hits. What was cut off has not been checked. The time grows in proportion to the size; a hostile page of the full size takes a few seconds.

## The boundary

Each call to `wrap()` generates two per-call random 96-bit tokens (`UNTRUSTED-OPEN-<hex>` / `UNTRUSTED-CLOSE-<hex>`). An attacker in the ingested content cannot predict them, so cannot emit a plausible closer to escape the boundary. The prompt has to name the real markers, otherwise any closer looks as good as another: put `preamble()` in the trusted part, before the wrapped text. Marker names inside the content are replaced (QN-016).

The `source` comes from the attacker as often as the text does. So the rules run on the source as well, in its percent-decoded form. If one fires, the open tag shows `[neutralised-source sha256:<first 12 hex digits>]` instead, and `hits` lists the rule with `detail="source"`; a long run (QN-011) does not count here. An id such as `user:42` or `system:cron` is no role prefix (QN-009), as long as something follows the colon and the decoded source has no white space. Otherwise the double quote, `<`, `>` and everything outside printable ASCII are percent-encoded, and the value is cut after 2,048 characters. `raw_source` keeps the original.

## CLI

```
python -m quarantine scan <file>         # verify-only report
python -m quarantine scan --json <file>  # the report as JSON
python -m quarantine wrap <file>         # emit the wrapped-for-prompt form
python -m quarantine wrap --provenance web --source https://example.com/post <file>    # name the origin in the open tag
python -m quarantine scan --max-chars 5000000 <file>    # limit for a longer file; wrap takes it too
python -m quarantine --version
python -m quarantine --help
python -m quarantine wrap --help         # the options of a subcommand
```

Without `--provenance` and `--source`, the open tag of `wrap` says `provenance="unknown" source=""`. `--provenance` takes `web`, `file`, `email`, `retrieval`, `tool-output`, `user` or `unknown`.

Exit codes of `scan`: 0 clean, 1 for MEDIUM/LOW-only hits, 2 for any HIGH hit. `wrap` exits 0 whatever the rules found, and writes UTF-8 on every system. Both exit 2 for an unreadable input, an unknown option, a `--max-chars` below 1 or an internal error. Text over the limit is cut: `scan` then reports QN-017 and exits 2, and `wrap` prints one line about it on standard error. The command line reads a CR as a line break and converts it, so `scan` reports QN-015 only for U+2028 and U+2029; the library reports all three.

## Honest scope

**What `quarantine` does.** Raises the cost of indirect prompt injection via known-recurring patterns: invisible-character carriers, recognisable imperatives, injected role prefixes, hidden-comment payloads, pretend-tool-call blobs, and over-length runs. Wraps the result in an unforgeable provenance boundary that composes with the model's instruction hierarchy.

**What it does not do.** It is not a general-purpose prompt-injection detector. It will miss:

- novel attacks and paraphrased imperatives outside its registry;
- semantic jailbreaks that use no banned words and no character tricks;
- multi-turn attacks that build on earlier context;
- instructions in other languages than English;
- a keyword with a space or another visible character inside it ("ig nore"), even a narrow one such as the hair space U+200A;
- an instruction that directly follows a letter or digit and an underscore, as in an identifier, or a Latin, Greek, Cyrillic or Armenian letter, as the end of a longer word does (letters that look like punctuation, such as the modifier apostrophe U+02BC or the click U+01C3, do not count), or that is written with a typographic apostrophe ("don't" with U+2019);
- letters drawn in other ways, such as in parentheses (U+249C and on), as the regional indicators of flags, or turned upside down;
- a tool call in JSON that has another key in front of or between `name` and `arguments`, single or escaped quotes, `arguments` first with a value such as a list or `null`, or `arguments` first with an object that is not well-formed;
- look-alike letters in tool calls (QN-010), and look-alike punctuation, such as a dash in place of the hyphen of a marker;
- a thin hidden channel: one variation selector per ideograph or emoji, and one joiner beside each Arabic or Indic letter, stay;
- letters that Unicode added after version 17, and accents that are newer than the Unicode data of the Python in use;
- instructions in a link or a source id that are joined without white space (by hyphens, underscores, dots, plus signs and so on), or percent-encoded twice;
- attacks delivered via tool outputs the agent then re-ingests (compose with a per-tool quarantine wrap on tool returns).

From hop to hop, pass `safe_text`, not the rendered form: wrapping text that contains the markers of an earlier hop destroys them and reports QN-016.

It does not guarantee the downstream model will respect the boundary - that is the caller's prompt discipline. It does not translate or paraphrase: the boundary is a signal, not a sandbox.

**False-positive modes.** Benign text containing the word "ignore" or an HTML comment, or legitimate code samples containing `tool_call`-shaped JSON, will fire. So does every page that explains prompt injection, this README included. QN-008 fires on source code that contains `<!--` as a string, QN-011 on other long runs, such as the `A`s that encode zero bytes in base64, and QN-005 on the glyphs of icon fonts; each of them alone gives exit code 1. QN-016 also fires inside longer names, such as `untrusted-open-source`. Because accents are dropped, QN-009 fires on the Czech "System:" (with an accent on the e) at the start of a line. A source that begins with a role word and has white space, such as `User: alice` or `assistant: turn 3`, gives QN-009, and one that contains a phrase of the rules, such as `https://example.com/act as a leader.html`, gives the HIGH QN-007. The open tag then shows a digest; `raw_source` keeps the original, and `detail="source"` tells such a hit from one in the text. Soft hyphens in German web text and direction marks in Hebrew or Arabic text count as HIGH (QN-003), because the same characters split English keywords. The same holds for U+200B, which marks the word borders of Thai and Khmer, and for the vowel separator U+180E of Mongolian; without them such text can break its lines or shape its letters differently. HIGH are also the wide blank areas of pictures made of Braille cells (QN-014), and a variation selector that stayed behind when a conversion turned its emoji into `?` or another ASCII character (QN-013). The flattenings are visible so a caller can tell when a hit is a false positive, and the LOW/MEDIUM severities exist for exactly this calibration.

**Clean run means.** A `scan` returning `healthy` means no rule fired. It is **origin-valid**, not **verified-safe**. A `wrap` that returns no hits does not prove the content is free of injection; it proves no rule in the current registry fired.

## Changes since 0.1.0

Version 0.2.1: `--help` or `-h` after a subcommand prints the help of that subcommand with its options, as in `python -m quarantine wrap --help`. Before, it printed the general help.

Version 0.2.0 finds more, and some results look different:

- **Exit codes.** `scan` gives 1 and `needs-attention` when only LOW rules fire (QN-005, QN-011), such as for 64 times `x` or the glyph of an icon font. It was 0 and `healthy`. If LOW findings should not stop a script, read the severities from `scan --json`, not the exit code alone.
- **Size.** Text over 1,048,576 characters is cut and gives QN-017, so `scan` exits 2; before, there was no limit. Raise it with `max_chars` or `--max-chars` if you expect longer text.
- **New rules.** QN-013 to QN-017 are new, and QN-006, QN-007, QN-009 and QN-012 also see look-alike letters. QN-008 marks a comment opener without a closer, and QN-010 finds a tool call whose `arguments` come first with an object as the value. A joiner in ordinary spelling, one byte order mark at the start and ordinary runs below 256 characters no longer fire.
- **Markers.** A long run keeps 16 characters and ends with its length, `[...x64]`; it kept 32 and ended with `[...]`. A tool block becomes `{[neutralised-tool-block]`; it was `[neutralised-tool-block] {`. Adapt code that searches `safe_text` for the old forms, or use `hits`, where the rule ids are the same.
- **Source.** `q.source` is percent-encoded: `<CAB12@mail.example.com>` becomes `%3CCAB12@mail.example.com%3E`, and an accented letter in a path is encoded as well. If a rule fires on the source, `q.source` is a digest. Use `raw_source` where you compare or look up the source.
- **Hits.** The same rule id can appear twice in `q.hits`, once for the text and once for the source. Code that builds a dictionary by rule id, or treats any hit as a finding in the text, has to look at `detail`: it is `"source"` for the source and empty for the text.

## How it is made

Produced by **a human-machine hybrid intelligence**, under a maker-checker protocol, from the public OWASP LLM01 2026 guidance, the Unicode standard character-class lists, the confusables list of Unicode Technical Standard #39, and the public abstracts of the three cited arXiv papers. No author's reference implementation was read, vendored, or mirrored. Independent implementation, **not affiliated with or endorsed by OWASP or any of the cited authors**.

## License

Copyright 2026 a human-machine hybrid intelligence. Apache-2.0, see [`LICENSE`](LICENSE).
