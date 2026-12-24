# budgetgov

A runtime budget governor for autonomous agents. Four caps - **tokens**, **time**, **call-count**, **spend** - evaluated as a hard, fail-closed stop with a tamper-visible record of what tripped. Zero dependencies, standard library only, Python 3.9+.

> Part of [agent-guard-lab](https://github.com/epimystic-dev/agent-guard-lab).
> One of the Epimystic labs: epimystic-lab / governance-lab / defense-lab / repro-lab / agent-guard-lab / ai-ethics-lab / convergent-disciplines-lab.

## The problem it addresses

OWASP's 2026 LLM Top 10 elevated **Unbounded Consumption** from LLM10 to **LLM06** - up four places - and the agent-era face of the risk is explicit in the release notes: runaway reasoning loops, unbounded tool calling, and Denial-of-Wallet. Dark Reading's 2026 piece *How AI Agents Can Trigger Runaway Costs for Enterprises* and OWASP's own agent-tool-fan-out simulation describe the same shape: an agent loop that keeps calling until something external stops it.

OWASP's recommended mitigations are "token-aware rate limits, hard spending caps, and agent circuit breakers." `budgetgov` is the smallest honest implementation of those three primitives as a reusable library.

## Install

```
pip install -e .
```

No runtime dependencies.

## Quick use

```python
from budgetgov import (
    Governor, TokenCap, TimeCap, CallCap, SpendCap, BudgetExceeded,
)

gov = Governor(
    token_cap=TokenCap(100_000),
    time_cap=TimeCap(300.0),       # seconds, monotonic
    call_cap=CallCap(50),
    spend_cap=SpendCap(5.00),      # dollars
    record_path="budget.jsonl",    # append-only JSONL
)

with gov.session(label="my-run") as s:
    for user_msg in queue:
        try:
            ticket = s.before_call(estimated_tokens=1200, estimated_cost_usd=0.012)
        except BudgetExceeded as e:
            # One-way seal: subsequent before_call also raises.
            print("stopped by", e.cap_name, "cap:", e)
            break
        tokens, cost = call_the_model(user_msg)
        s.after_call(actual_tokens=tokens, actual_cost_usd=cost, reservation=ticket)
```

`python examples/wrap_a_loop.py` runs a loop with made-up calls: six go through, then the spend cap stops it.

## How the caps compose

- **Fail closed.** If a `TokenCap` is configured and `before_call` is called without `estimated_tokens`, the call is refused and the session is sealed - the governor does not invent an estimate. Same rule for `SpendCap` / `estimated_cost_usd`.
- **Reservation before action.** `before_call` reserves against each cap *before* the call runs. If the reservation would exceed a cap, the call is refused.
- **Reconcile after.** `after_call` replaces the whole reservation with the actual, so the unused part of an estimate is available again. If the call failed, pass zeros. If the actual overshot a cap, the session is sealed - the overshot call completed, but the next reservation is refused.
- **NaN counts as plus infinity.** A configured cap refuses an estimate of NaN or infinity and seals the session; such an actual seals it too. A dimension without a cap is not affected. The caps themselves refuse NaN, infinity and `bool`; for no limit, pass `None` to `Governor`.
- **Arguments are checked first.** `bool`, text and other non-numbers raise `TypeError`, negative numbers `ValueError`, before any counter changes. Values that `float()` accepts, such as `Decimal` or numpy scalars, are converted. A fraction of a token is rounded up.
- **One-way seal.** Once sealed, `before_call` raises `SessionLocked`. There is no reset. The rule: a stop cannot be argued past.
- **Cap-order on simultaneous overrun:** time, call, token, spend. Time is checked first because it is the only cap that can trip without any caller input.

## Overlapping calls: use the ticket

`before_call` returns a `Reservation` (`id`, `tokens`, `cost_usd`). Hand it back with `after_call(..., reservation=ticket)`, and exactly that reservation is released. A ticket that is unknown or already used raises `RuntimeError`; anything that is not a `Reservation` raises `TypeError`.

The ticket is optional. Without it, the smallest open token amount and the smallest open cost are released. With one open call that is exact. When calls overlap - threads, or an async loop with several calls in flight - it may hold back too much and refuse a call too early, but never too little. So use tickets whenever calls overlap. `session.reserved` shows what is held for open calls; it is exactly zero when none is open.

## The record

If `record_path` is set, every session appends to a JSONL file. Four kinds of entries: `opened`, `reservation`, `refused`, `closed`. Each line has `seq`, `ts`, `kind`, `payload` and `session`, an id that all lines of one session share; `seq` counts from 1 within a session.

Several sessions, threads or processes may write to the same file. Each line is written under a lock on `<record_path>.lock`, a small file that stays there and can be ignored. A relative `record_path` means the folder in which the session was opened, also if the program changes its working directory later. If the lock cannot be had within 10 seconds, `TimeoutError` is raised. The lock is advisory and meant for local disks. It takes time: on Windows, a line costs a few milliseconds instead of less than one.

NaN and infinity are not JSON. They are written as `null`, and `payload.non_finite` lists where they stood, for example `["used.spend"]`.

A caller can inspect the record after the fact:

```
python -m budgetgov verify budget.jsonl
python -m budgetgov verify --json budget.jsonl    # the report as JSON
python -m budgetgov tail budget.jsonl             # the last 5 entries
python -m budgetgov tail -n 20 budget.jsonl       # the last 20 entries
python -m budgetgov tail --help                   # the options of a subcommand
```

`verify` returns rc 0 on healthy, rc 1 on needs-attention (e.g. opened-but-never-closed), rc 2 on unhealthy (unreadable, seq gaps, numbers that are not JSON). `tail` returns rc 0, or rc 2 if the file is unreadable. An unknown flag is rc 2, and so is a crash of budgetgov itself, which prints one line, `budgetgov: internal error: ...`, on standard error. Since 0.2.1 the exit code of a crash is 2 even if standard error cannot be written. `verify` checks each session in the file on its own, and the messages of BGR-003, BGR-005 and BGR-006 start with `session N of M`. In lines without a `session` field, written by 0.1.x, an `opened` line with `seq` 1 starts the next session. The record is not cryptographically chained - compose it with a hash-chained ledger (e.g. from `governance-lab`) if that is what you need.

## Rule registry (the `verify` surface)

| Rule | Severity | What it fires on |
|---|---|---|
| BGR-001 | HIGH | record is unreadable or malformed, or a line is nested more than 256 levels deep |
| BGR-002 | MEDIUM | record is empty |
| BGR-003 | HIGH | within one session, seq numbers are not a monotonic 1..N sequence |
| BGR-004 | MEDIUM | unknown record kind |
| BGR-005 | MEDIUM | a session has no opened entry |
| BGR-006 | MEDIUM | a session was opened but never closed |
| BGR-007 | HIGH | a line contains the token `NaN`, `Infinity` or `-Infinity`, which is not JSON (RFC 8259 section 6); in a 0.1.x file this also hints that a limit was switched off |

## Honest scope

**What `budgetgov` does.** Enforces the four caps the caller declares. Refuses calls fail-closed on missing estimates against configured caps. Seals the session on any trip. Writes an append-only record that several sessions can share.

**What it does not do.** It is not a pricing oracle - it does not know what the next call costs; the caller declares the estimate and the actual. It is not a token counter - the caller declares token counts. It is not a scheduler, a retry policy, or a cost allocator. It makes no cryptographic claim about the record. It is not a defense against a caller who declares false estimates to defeat its own cap. Compose it with a tokenizer, a pricing table, and a hash-chained audit (e.g. a `governance-lab` ledger) for a full control.

**False-positive modes.** The record's `BGR-006` ("opened but never closed") fires if a session was killed mid-run or is still running; this is informational and may be expected during crash analysis. `BGR-003` fires on a 0.1.x file in which several sessions wrote at the same time, because those lines carry no session id.

**Clean run means.** A `verify` that returns `healthy` is origin-valid for the record file - it has the shape of a file written by one or more `budgetgov` sessions that each opened, ran, and closed, with monotonic seq numbers and known kinds. It is not a statement about whether the caller's declared estimates were honest.

## Changes

**0.2.2**

- `--help` or `-h` after a subcommand prints the help of that subcommand with its options, as in `python -m budgetgov tail --help`. Before, it printed the general help.

## How it is made

Produced by **a human-machine hybrid intelligence**, under a maker-checker protocol, from the public OWASP LLM06 2026 guidance and the public Dark Reading 2026 reporting. No reference implementation of any named gateway product was read, vendored, or mirrored. Independent implementation, **not affiliated with or endorsed by OWASP, Dark Reading, or any gateway vendor**.

## License

Copyright 2026 a human-machine hybrid intelligence. Apache-2.0, see [`LICENSE`](LICENSE).
