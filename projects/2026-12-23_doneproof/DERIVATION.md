# Where the rules of doneproof come from

## Read this first

doneproof asks its questions in a certain order: what should be different, how is it now, did
the place change, did it change into the right thing, is it still so at the end, and what could
not be read. That order, and the distinctions behind it, were worked out from the DIYAN
Sciences, a body of eight sciences by Devaraj S. This page shows which passage led to which
rule, so that anybody can check the step from one to the other.

It is evidence for one thing only: that a rule has an origin that can be looked up, or that it
has none in the books. It is no evidence

- **that the tool works.** Only the tests in `tests/` say something about that.
- **that the books are right.** What they say is reported here as their author's claim. We did
  not test it. Whoever rejects all of it can still use the tool.
- **that the books speak about scripts, config files or software agents.** The layers used
  here speak mostly about people: how somebody pictures the world, acts on it, and learns what
  came of it. Applying that to a program and its record is our step, and that step can be wrong.

The books are published under CC BY-NC-ND 4.0. This page, and the rules that were worked out
from the books, are published with the author's permission. The permission does not say that the
derivation is right or that the tool works.

Everything on this page is in our own words, except the sentences in the last section. Nothing
from the books is used as data, rule text or schema in the code.

### How to read the references

`D9 9.16` means layer 9 of the book on dimensions, section 9.16. `D` is the book on dimensions,
`X` the book on the dimensional universe, `M` the book on money. The layers of `M` have no
numbered sections, so the part is named instead.

## From the books to the rules

| Rule or step | Layer and section | What the layer says, in our words | What was built from it |
|---|---|---|---|
| Two separate fields, expected and read | D9 9.3, 9.33, 9.57 | What is held inside and what is there outside do different jobs. An error can only show if the expected and the actual are two things. | The wanted value and the readings are stored apart, and neither is ever filled in from the other. |
| Write the expectation first | D12 12.23; M252, "The mechanism" | A comparison needs an expectation that was kept. If the intended change is not named in a form that can be examined, any response can be picked as proof of success. | Expectations come before acting, and there is no way to edit or drop one. |
| The first picture is read | D10 10.4, 10.6, 10.11 | A picture of the world is a limited sample that arrives with a delay. What is filled in from inside proves nothing about the outside. | The starting state always comes from a reader. A place that could not be read is never filled with the last known value. |
| Already so: `DP-001` | X9 9.13; D19 19.9; X25 25.41 | A change is a difference from the condition before it. Until something is rearranged there is only intention. | `becomes` is refused if it is already met. |
| Nothing to keep: `DP-001` | X37 37.12 | Only an agreement that once existed can be lost. | `stays` needs something that is there. |
| Two separate checks: `DP-002`, `DP-012` | D9 9.16; X37 37.20 | A picture can be orderly in itself and still not fit the world. The two have to be judged separately. | Expectations are checked against each other, and `verify` answers twice: once for the record, once for the outside. |
| Read again, do not count minutes: `DP-004` | D12 12.13; X37 37.21, 37.35, 37.37 | A picture that was right can go out of date. The time that passed does not decide it, and no single limit fits every task. | The outside is read again before every attempt. There is no age limit. |
| The action's own message is kept apart | M252, "The DIYAN Sciences derivation"; X60 60.9 | That an activity was carried out shows only that it took place. The result has to be determined from what became real. | `said()` has a field of its own that no rule reads. |
| A failed action is read back too | D19 19.36, 19.52; X9 9.12 | Trying something and getting it are different, and a try that missed may still have left traces. | The outside is read after an exception as well. |
| Two kinds of "not as expected": `DP-007`, `DP-008` | X25 25.54, 25.55; D19 19.51 | Whether anything changed, and whether the intended thing came about, are two questions. | The outcomes `unchanged` and `different`. |
| Unread is its own answer: `DP-010` | X37 37.38, 37.39; M252, introduction | Missing knowledge is not yet a mismatch, and it can be stated correctly that something is uncertain. Silence is not proof of success. | `unread` is never counted as met, unchanged or different. |
| No repetition without a change: `DP-005` | M146, "The DIYAN Sciences derivation"; D12 12.26, 12.27; X37 37.29 | A result that comes back should change what is done next. Information that arrives and changes nothing does not bring picture and world together. | The same try from the same state needs a new reason. |
| No answer is not a no: `DP-006` | D10 10.4; X60 60.23 | Information travels with a delay. Something that broke off after its start must not be treated as completed. | A try without a normal end is in doubt and is not repeated blindly. |
| Causes are not guessed | X37 37.74; M147, "The DIYAN Sciences derivation" | A failed result can have several causes and does not name its own. | Messages say what was read and what to check, never why. |
| Everything, read at the end | X65 65.19, 65.25, 65.62; X78 78.5, 78.54; X91 91.20 | Something is complete when its defined conditions are met: not when the effort ends, when parts are finished, or when somebody says so. | `done()` needs every expectation to be met in one last reading. |
| Lost again: `DP-009` | D12 12.55; X25 25.51; D19 19.39 | Agreement has to be kept up, and what was brought about can fall apart again. | An earlier confirmation does not count at the end. |
| Watching what must not change | D19 19.59 | An action can have effects that nobody intended. | `stays`. |
| Other endings: `DP-013`, `DP-014` | X65 65.22, 65.23; X78 78.17, 78.50 | Pausing, giving up and completing are three different things, and standing still does not show that something is complete. | `stop(why)`; and a record without an end is reported. |
| No change shown: `DP-015` | D19 19.6, 19.9 | Without a rearrangement nothing was brought about, however strong the intention. | `verify` points out a "done" without a confirmed change. |
| Say what was not read: `DP-016` | M252, "The mechanism"; M253, "The mechanism" | Every way of looking has a blind side, and a report should name it. | An expectation that cannot be read again is listed. |
| What the report claims | X78 78.34; X9 9.13; X65 65.20 | A completion record names the target, the conditions and the time. A result does not show who caused it, and complete is not the same as successful. | The closing lines of every report. |

## Ours, not the books'

### Where the books limit the tool

- **Creating is more than carrying out.** D19 and X25 describe a person who sees a whole
  situation and rearranges it. X25 25.81 says that following an established procedure is not
  automatically that. We use only the difference between acting and an actual change, and say
  nothing about what an agent is.
- **Losing touch is described for people.** X37 is about how a person loses touch with the
  present. Using it for a software record is our transfer.
- **"Unchanged" says less than it seems to.** D19 19.50 says that every such action leaves
  something altered. `unchanged` therefore means only: what was read is unchanged.
- **X60 is about changes that start inside a person.** Only its separation of trigger, change
  and result, and what it says about interruption, are used.

### What the books do not say

- The five readers, the strict reading of JSON and text, the size limits, and the canonical form
  used for comparing.
- `DP-003`: taking the first reading twice, and that one run is one sequence of steps.
- Which expectations contradict each other (`DP-002`). The books give the separate inner check,
  not the cases.
- One try per stated reason (`DP-005`). X37 37.35 rejects a universal number, so ours is a
  setting.
- `repeat_is_safe` (`DP-006`), which comes from the practice of idempotent requests.
- That an emptied file or folder does not count as changed.
- `DP-011`, the severities, the exit codes, the record format, writing an attempt before it
  acts, and every other detail of refusing when in doubt.
- The gate in front of "done", the command line, and the wish to use any of this for software
  agents.

## Where this meets existing work

None of these steps is new when taken alone.

| Rule or step | Existing work |
|---|---|
| Expectation before, check after | Postconditions with old values, from design by contract; test-first development |
| `DP-004` | The lost-update check of [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html), section 13.1.1 (If-Match) |
| `DP-006` | RFC 9110, section 9.2.2, on repeating requests that are not idempotent; [arXiv 2609.29095](https://arxiv.org/abs/2609.29095), on repeated writes by agents after a lost answer |
| Checking the state instead of the tool's answer | [arXiv 2608.02645](https://arxiv.org/abs/2608.02645), on conditions checked after tool calls and before retries |
| Strict JSON in `DP-010` and `DP-011` | [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.txt), sections 4 (unique names), 6 (no NaN or Infinity), 8.1 (encoding) and 9 (limits on depth) |
| Naming one field in a JSON file | [RFC 6901](https://www.rfc-editor.org/rfc/rfc6901.txt), JSON Pointer |
| The need for it | [arXiv 2611.25760](https://arxiv.org/abs/2611.25760), on unfaithful work reports by coding agents |

The README compares doneproof with server-state checkers, contract libraries and stop scripts.
None of the authors of these papers and standards has reviewed or endorsed this project.

## Quotations

The quoted sentences are (c) Devaraj S, DIYAN Sciences, CC BY-NC-ND 4.0,
https://sarvasunya.com, used with the author's permission. They are not covered by this
project's licence. Each was compared with the text of its section by a program. A line break
inside a quotation is shown as a space.

> "internal coherence does not guarantee external correspondence." (D9, section 9.16)

> "A correct model at one moment may become incorrect at the next." (D12, section 12.13)

> "The uncertainty itself may be accurately represented." (X37, section 37.39)

> "Therefore, an observed consequence must not automatically be attributed to one human operation." (X9, section 9.13)

> "Interruption Must Not Be Misclassified as Completed Target-State Realization." (X60, section 60.23)

> "The End of Human Effort Alone Does Not Automatically Establish That the Task Was Completed." (X65, section 65.19)

> "A State Cannot Be Called Complete Merely Because Its Participant Declares the Work Finished." (X78, section 78.5)

> "Completion of a planned activity confirms that the activity occurred." (M252, part "The DIYAN Sciences derivation")

> "Repeating the same act without examining the result would preserve exposure while losing much of its learning value." (M146, part "The DIYAN Sciences derivation")
