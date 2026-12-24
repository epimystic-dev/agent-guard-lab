# actionlog

An append-only, SHA-256 hash-chained action audit log for autonomous agents.

> Part of [agent-guard-lab](https://github.com/epimystic-dev/agent-guard-lab).
> One of the Epimystic labs: epimystic-lab / governance-lab / defense-lab / repro-lab / agent-guard-lab / ai-ethics-lab / convergent-disciplines-lab.

## Why

Three convergent 2026 arXiv papers --
[`2609.01931`](https://arxiv.org/abs/2609.01931) "Agent Flight Recorder" (Sept 2026),
[`2609.35659`](https://arxiv.org/abs/2609.35659) "Tracekit" (Sept 2026),
[`2609.04017`](https://arxiv.org/pdf/2609.04017) "A Black Box for Agentic Processes" --
plus the Hugging Face July 2026 breach post-mortem (roughly 17,600 attacker actions reconstructed from logs) all propose or require the same primitive: an append-only hash-chained ledger of every agent action, verifiable after the fact. OWASP's 2026 LLM Top 10 names "immutable logging" as a defense-in-depth control for both LLM01 (indirect injection) and the agent-era risks.

Without a tamper-evident chain, those logs are only as trustworthy as the host that wrote them. `actionlog` is the smallest vendor-neutral, standard-library primitive that implements the shape:

- **SHA-256 hash chain**. Each record carries `prev_hash` = previous record's `self_hash`; the first record uses a 64-zero genesis.
- **Canonical JSON serialisation**. `sort_keys=True, separators=(',',':'), ensure_ascii=True, allow_nan=False`, so a byte-wise re-hash is stable across platforms and every line is parseable by a strict RFC 8259 reader. `NaN`, `Infinity` and `-Infinity` are refused at `append()` time with `LogError`; they would otherwise be written as the non-standard bare tokens Python's default emits.
- **`.head` sidecar**. The last `(seq, self_hash)` is written atomically next to the chain file; a reader detects a truncated chain by comparing the sidecar to the actual tail. The sidecar alone does not stop someone who rewrites it as well; see [Keep the head elsewhere](#keep-the-head-elsewhere).
- **A `verify()`** that walks the chain up to the first HIGH finding and names everything it met on the way, each with a `TamperKind` (one of thirteen) plus a rule id. A MEDIUM finding, such as an empty line, does not end the walk, so it cannot hide an edit behind it.
- **A check before writing**. The first `append()` to an existing file verifies the whole log, and later ones verify what other writers added. A damaged or shortened log raises `LogIntegrityError` and stays as it is, so an append never covers up a deletion.
- **Several writers**. Threads and processes that use this library can share one file; they take turns through an advisory lock on `<path>.lock`.
- **Zero dependencies**. Python 3.9 or later, standard library only.

## Install

```
python -m pip install -e .
```

## Quick example

```python
import actionlog

log = actionlog.ActionLog(path="agent-actions.jsonl")
log.append("tool.call", {"name": "search", "args": {"q": "example"}})
log.append("tool.result", {"ok": True, "n_hits": 3})
log.close()

v = actionlog.ActionLog(path="agent-actions.jsonl").verify()
assert v.ok, v.break_detail
```

A tampered chain fails fast and names what broke:

```python
# After an attacker edits one record's payload...
v = actionlog.ActionLog(path="agent-actions.jsonl").verify()
if not v.ok:
    print("tamper at seq", v.break_seq, ":", v.break_kind.value)
    # tamper at seq 1 : hash-mismatch
```

`v.scan.findings` lists every finding, HIGH first. `v.n_records` counts the verified records, and `v.head` names the last of them.

## Keep the head elsewhere

The sidecar is not secret. Whoever can shorten the log can rewrite the sidecar to match, and the log then verifies. Only a copy of the head that is kept elsewhere shows this. Store `head_token()` where the agent cannot write, for example in the memory of the host, in a ticket or on another machine, and pass it back later:

```python
token = log.head_token()          # "1:5f0c..."

v = actionlog.ActionLog(path="agent-actions.jsonl").verify(expected_head=token)
```

A log that has grown since still passes. A log that no longer contains that record is `AL-012`. The hash without the number is accepted as well. `verify(require_head=True)` makes a missing sidecar a HIGH finding.

## After a crash

A crash in the middle of an append can leave half a line, or a complete line that the sidecar does not know yet.

| state of the file | `verify` | next `append` | `recover` |
|---|---|---|---|
| half of the last line | `AL-005`, exit 1 | refused, file unchanged | removes the fragment and appends a `log.recovered` record with its length and SHA-256 |
| complete last line, sidecar one record behind | `AL-013`, exit 1 | continues and repairs the sidecar | repairs the sidecar |
| complete last line without its newline | nothing, or `AL-013` | adds the newline and continues | adds the newline and repairs the sidecar |

```python
done = actionlog.ActionLog.recover("agent-actions.jsonl")
done.action   # none, newline-added, head-advanced or fragment-removed
```

`recover` acts only if every finding is `AL-005` or `AL-013`. Otherwise it raises `LogIntegrityError` and leaves the file as it is. A host can call it at every start.

## CLI

```
python -m actionlog --help
python -m actionlog --version
python -m actionlog verify   --help          # the options of a subcommand
python -m actionlog verify   <path> [--json] [--require-head] [--expect-head SEQ:HASH]
python -m actionlog show     <path> [--json]
python -m actionlog recover  <path>
python -m actionlog append   <path> --action tool.call --payload '{"k":"v"}'
```

Exit codes:

- `0` -- `verify`: clean. `show`: every line is a readable record. `recover`: nothing was wrong, or the log was repaired. `append`: written.
- `1` -- `verify`: MEDIUM-only findings (`AL-005`, `AL-006`, `AL-007`, `AL-011` or `AL-013`); nothing worse was found. `show`: at least one line is damaged.
- `2` -- `verify`: HIGH finding. `append`, `recover`: refused. All: unreadable input, unknown flag, or a crash of actionlog itself (one line, `actionlog: internal error: ...`, on standard error). Since 0.2.1 the exit code of a crash is 2 even if standard error cannot be written.

`show` prints `line N: damaged` in place of a line that it cannot read, and skips empty lines. With `--json` the array holds the readable records, and the damaged line numbers go to standard error. `show` does not check the chain; that is what `verify` is for.

## Rules (the verify-side registry)

Every rule id maps 1:1 to a `TamperKind`. A caller holding either knows which the other is.

| id | severity | kind | summary |
|---|---|---|---|
| `AL-001` | HIGH | `hash-mismatch` | a record's stored `self_hash` does not match the SHA-256 of its canonical form -- the record was edited after it was written |
| `AL-002` | HIGH | `prev-link-broken` | a record's `prev_hash` does not match the previous record's `self_hash` -- a record was inserted, deleted or reordered |
| `AL-003` | HIGH | `seq-skip` | seq numbers are not consecutive `0..N-1` -- a record was deleted or forged |
| `AL-004` | HIGH | `head-mismatch` | the `.head` sidecar disagrees with the chain tail or is unreadable -- the chain was truncated or the sidecar was tampered |
| `AL-005` | MEDIUM | `trailing-garbage` | bytes after the last newline that are not a JSON object -- a crash during append may have left a half-record, or the file was appended to by a non-actionlog writer |
| `AL-006` | MEDIUM | `genesis-prev-nonzero` | the first record's `prev_hash` is not the 64-zero genesis -- the chain was pre-pended or the writer was buggy |
| `AL-007` | MEDIUM | `empty-line` | an empty line was found in the log -- a crash during append may have left it, or the file was mutated externally |
| `AL-008` | HIGH | `malformed-json` | a line is not a JSON object in valid UTF-8, or its payload is nested more than 500 levels deep -- the file was mutated externally or the writer failed mid-line |
| `AL-009` | HIGH | `missing-field` | a parsed record is missing one of the required fields (`seq`, `ts`, `action`, `payload`, `prev_hash`, `self_hash`), or its `seq` is not an integer -- the record was tampered with or truncated |
| `AL-010` | HIGH | `non-canonical-line` | the hash is right, but the stored bytes are not the canonical form (a repeated key, other spacing, key order or escapes), or the line holds `NaN` or `Infinity` -- another reader may see a different record |
| `AL-011` | MEDIUM; HIGH with `require_head` | `head-missing` | the log has records but no `.head` sidecar -- the sidecar was deleted or not copied along, so a truncated chain would go unnoticed |
| `AL-012` | HIGH | `anchor-mismatch` | the log has no record with the expected head -- records were deleted or the chain was rebuilt |
| `AL-013` | MEDIUM | `head-lagging` | the `.head` sidecar names exactly the record before the last one -- an append was interrupted between its two writes |

A copy of the log with Windows line endings is not a finding.

## What actionlog does NOT prevent

A guard that over-claims is worse than no guard, so these are explicit:

- **Tampering** -- it only makes tampering **visible**. A diligent reader who runs `verify()` after every read catches edits, inserts, deletes and reorders; a reader who does not, does not.
- **An attacker who holds the current `head`** from **forking the chain**. A fork past the point of compromise re-hashes cleanly from a new genesis if the attacker regenerates every record; `actionlog` does not sign the chain. Only a head that was kept elsewhere shows it, and only for the records up to that head.
- **Someone who can rewrite both files**. The `.head` sidecar exposes a shortened log only as long as it is left alone.
- **Wholesale deletion** of the log and its sidecar. If both are gone, `verify()` sees an empty chain, unless it is given an expected head. A sidecar that is left behind without its log is `AL-004`.
- **Writers that do not use this library**. The lock is advisory and meant for local disks; network file systems may ignore it.
- **Refusal to append**. A compromised writer that silently refuses to log actions produces a chain that is internally consistent but incomplete; detect this with a separate liveness signal.
- **Replay against a replica**. Two replicas may each verify cleanly yet diverge; replication / consensus is a separate layer.
- **Semantic validation** of what is in a record. `actionlog` records whatever the caller passes to `payload`; it does not interpret it.

A clean `verify()` means **this chain is self-consistent and matches its sidecar** -- never **these actions were authorised** or **nothing was deleted before writing**.

## Limits and false alarms

- `verify()` does not take the lock. If it runs exactly while another process appends, it can report `AL-004`, `AL-005` or `AL-013` for a healthy log. Run it again.
- A log that is copied or moved without its `.head` file is `AL-011` and can be read but not continued. A new log cannot be started next to the `.head` file of an old one either. Move the two files together.
- The first `append()` to an existing file takes time in proportion to its size, a few seconds for 100,000 records. Split much larger logs.
- A payload may be nested 500 levels deep. `append` refuses a deeper one. The number is fixed so that a log gets the same answer on every computer.
- Logs written by version 0.1.0 with number keys in a payload keep failing with `AL-001`. Start a new file for them. Since 0.2.0 such keys are stored as the strings that a JSON reader will see.

## Composition

- With `budgetgov`: use `actionlog` as the record substrate; call `log.append("budget.refused", {...})` from the caller when the governor seals, so the audit chain is tamper-evident. `budgetgov`'s own `budget.jsonl` writer is NOT tamper-evident; it is a simple JSONL for inspection.
- With `saferun`: call `log.append("subprocess.run", {...})` before and after each `runner.run(argv)`.
- With `quarantine`: call `log.append("ingest.wrapped", {...})` with the hits list after each `wrap()`.

## Changes

**0.2.2**

- `--help` or `-h` after a subcommand prints the help of that subcommand with its options, as in `python -m actionlog verify --help`. Before, it printed the general help.

## How it is made

Produced by **a human-machine hybrid intelligence**, under a maker-checker protocol, from the convergence of arXiv papers 2609.01931 (Agent Flight Recorder), 2609.35659 (Tracekit), 2609.04017 (A Black Box for Agentic Processes) and 2607.05518 (aiAuthZ) as read from their public abstracts. No reference code from any of those projects was read, vendored, or mirrored. SHA-256 and the Python stdlib `hashlib` / `json` interfaces are canonical. The tamper taxonomy (edit / insert / delete / reorder / fork / head-mismatch) is read from the Agent Flight Recorder abstract and generalised; the specific rule-id numbering (`AL-001..AL-013`) is this project's own. Independent implementation, **not affiliated with or endorsed by any of the cited authors**.

## License

Copyright 2026 a human-machine hybrid intelligence. Apache-2.0, see [`LICENSE`](LICENSE).
