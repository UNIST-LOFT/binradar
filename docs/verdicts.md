# How to read a BinRadar verdict

Start with the run's **`final.sbsv`**, not the last line of a worker log.
A completed selection, a published predicate, a mutation-only result and a
FINAL report answer different questions. A run can finish successfully while
coverage is partial, a candidate is unobserved, or every candidate is rejected.

## Find the right result

A numbered run normally lives under `WORKDIR/out/PREFIX-NNNNN/`, with
`progress.sbsv` in the parent. With an explicit `--output`, progress and results
live in that directory. Match the run ID and prefix. A progress `done` row can
precede publication of the report; check the report's own terminal row.

| What you have | What it establishes |
|---|---|
| `patch-selection.json` | A fixed trial met the selection policy on observed cases, or an ERM family and action were prepared. |
| `observation-plan.json` | Which extra inputs may be collected. Not whether a guard works. |
| Published synthesis result | A candidate bound to evaluated artifacts and evidence. `verified=false` remains meaningful. |
| GPE `result.json` / `candidate.json` / `paired-result.json` | Saved subject outcome, paired arms, or exact evaluated selection, under its own format. `evaluated` and `published` are not independent verification (`verified=false`); partial/unreconciled checkpoints are not final-pool winners. |
| GPE `gpe-final.json` / `gpe-final.sbsv` | Independent verification (`gpe-verification-v1`) produced by `binradar-verify-gpe` on the exact authenticated `.brgpatched` artifact and descriptor (concrete QASAN/native + optional held-out + optional fresh/bound resident mutation). Separate from unverified synthesis JSON and legacy `final.sbsv`; `verified=true` records that independent verification produced a `not_rejected` or `rejected` verdict. |
| Single mutation check | `rejected`, `not_rejected` or `unavailable` for a fixed candidate on the recorded mutation comparisons. Not concrete verification or FINAL. |
| `final.sbsv` | Reduction of the configured verification evidence, including coverage, per-patch results and failures. |

### GPE required domains

GPE FINAL records `required_domains` and `disabled_domains`. A verified
`not_rejected` requires complete evidence and a valid independent fault reference
for every required concrete/mutation domain, plus all requested held-out inputs.
A gap in one required domain cannot borrow success from another. An independently
witnessed rejection still yields `rejected` even when another domain is incomplete.
An empty resident inventory is mutation coverage unavailable, not success.

Frozen-input FINAL authenticates the digest-pinned view saved by both the
publication and generation, including standalone and verify-only runs. It checks
**every offered SYSTEM input**, even inputs not warmed during synthesis, with
original IDs and target/normal/other-crash labels. A missing or mismatched view
is an evidence error, never permission to use only the PoC or the whole physical
producer. Partial parent collection cannot establish complete verified success.
Fresh mutation verification remains a separate domain.

For a timed frozen view, `binradar-verify-gpe --verify-frozen-tail` optionally
checks the authenticated complementary temporal tail after in-scope concrete,
held-out and mutation obligations, within the same verification allowance. It
is off by default and does not read excluded payloads when disabled. Its
`frozen_tail` report separates labels, counts, outcomes, gaps, elapsed time and
verdict from selected inputs and normal-only held-out controls. An empty tail is
`not_applicable`; an exhausted allowance or unavailable evidence is a gap. A
requested failed or unavailable tail prevents overall `not_rejected`. Each input
is digest-checked as it is staged for native or QASAN execution, not by a bulk
tail precheck. A corrupt or missing input and an expired allowance are case-local
gaps: completed peer outcomes and independent rejections remain in the report.
This is a temporal holdout, not a statistically independent corpus.

Frozen publications use file-owner-relative references, including candidates
embedded in nested destination results. Preserve the source, generation, view
receipt and inventory together when moving a run. FINAL authenticates a relocated
legacy producer against the saved view binding, not its new path or inode.

`binradar-verify-gpe --timeout` and an explicit caller deadline are honored above
1800 seconds; 1800 is only the default when neither is supplied. An omitted
mutation cap uses the remaining overall allowance. `--overwrite` replaces only
inactive, unreferenced verification outputs. Campaign-bound outputs are pinned
and cannot be replaced; source trees, selected publications and active writers
remain protected. Verification hashes immutable native identities once per
admission, executes admitted binaries directly, and checks their admitted file
versions before publication.

## Read the FINAL rows in this order

1. **`[start]` and `[done]`** identify the evidence, run, failed phases and
   `wall-time-reached` status. `remaining_patches` is the concrete survivor set;
   `binradar_remaining_patches` also accounts for mutation rejections.
2. **`[fault-reference]`** reports whether hard mutation crash classification
   was available. If the reference is invalid, some comparisons remain useful,
   but an unmatched mutation crash is *unclassified*, not a known other fault.
3. **`[coverage]`** separates raw commits, usable frames, original outcomes,
   missing patch-0 observations and the completeness of state collection. The
   coverage label is about the mutation phase, not the whole program.
4. **`[verifier]`** is the concrete verdict per candidate. For its survivors,
   check **`[binradar]`** separately. A candidate with no usable mutation
   observation can remain in the survivor set and still say `res unavailable`
   with `reason no-observation`. Disabled or failed mutation analysis can
   leave only the concrete verdict.
5. **`[confidence]`** is a ratio of counted positive evidence to total evidence,
   or `0.0` for no counted evidence. Read both counts. This is not a probability
   of correctness. A concrete survivor can have a confidence row even when
   mutation evidence subsequently rejects it.

### Worked example: why the survivor list is not enough

Imagine candidates 1, 2 and 3. The concrete verifier rejects 3. Mutation
comparisons independently reject 1 and 3, while candidate 2 has no comparable
mutation observation. The rejection-set row would read:

```text
[final] [rejection-sets] [standalone 1,3] [overlap 3] [incremental 1] [final-survivors 2] [truncated-sets ]
```

`standalone` counts every mutation rejection, `overlap` the intersection with
concrete rejection, and `incremental` only the new ones. Do not add the two
rejection totals without subtracting the overlap. Candidate 2 was **not
rejected**; that does not mean its mutation check passed. Each ID list is
limited to 512 entries. A name in `truncated-sets` means to use the exact
count from `[coverage]`, not the length of the displayed list.

## Keep the two fault references separate

**Concrete execution** compares with the original representative's acknowledged
QASAN instruction identity. Rewritten `.brgpatched` instructions require the
artifact-bound exact E9 instruction map; signal attribution starts at the
original ELF entrypoint, not the rewritten loader. A relocated instruction
maps only to its recorded original PC. An unmapped E9/helper or other
unattributed crash remains unavailable, never a successful repair or an
identified different fault. GPE FINAL counts normal preservation, held-out normal
completion and fired target-to-normal repairs only from evaluated cases, never
from incomplete branch/outcome evidence or runtime errors. A scalar BRGC byte/hit
cap alone does not erase an exact direct execution's
complete independent branches and outcome; its well-formed prefix must agree,
and it cannot predict another candidate. A native `[gpe-error]` (including an
unsupported provider) remains a gap even when its process exit is the requested
normal exit. Exit 125 is not reserved: a legitimate completed execution with
usable evidence still counts. Authenticated firing and traps remain visible even
when other evidence is unavailable; a trap never counts as normal preservation.
A candidate reproducing the reference fault or trapping in its predicate is
rejected. Normal-to-normal branch differences reduce confidence but are not by
themselves hard concrete rejections. That differs
from [fixed selection](workflow.md), which rejects any observed normal repair
activation. See [concrete comparisons](concrete-oracle.md).

**Mutation execution** uses the committed unmodified attempt 1, patch 0 of the
chosen instrumented artifact. No `.orig` probe, preflight or later mutated
control may replace that reference. In each subsequent attempt, compare the
candidate with patch 0 **on that same mutation**:

| Patch 0 | Candidate | Mutation classification |
|---|---|---|
| Reference fault | Reference fault | Reject: `same-crash`. |
| Normal | Reference fault | Reject: `introduced-crash`. |
| Crash | Normal | Positive comparison; not proof of correct output or activation. |
| Normal | Normal | Equal branch vectors count positively; unequal vectors count only toward the denominator. |
| Missing required branch observation | Any | Not a comparable pair. |

Other crash combinations do not supply a hard target rejection. An independent
known trap is not a valid publication merely because no target crash was seen.
The baseline alone contains no candidate comparison. A valid rejection remains
meaningful even if later attempts time out.

Under `coverage-v9` the tracer distinguishes `guest-signal`, `provenance-access`
and `syscall-request`. Matching requires the same source and instruction identity,
including the guest signal where applicable. A shared-library identity uses the
image digest and ELF offset. If attribution uses a main caller, an unwound
shared-library callee must also match by image and function, falling back to
instruction offset when no enclosing symbol is available. An admitted
`finding-stop` ends analysis at the finding: it is not evidence of the guest's
later exit or signal. A request violation need not mean the host transferred
any bytes.

## Interpret missing coverage

| `binradar-coverage` | Meaning |
|---|---|
| `complete` | The finite planned queue was exhausted with complete collection, consistent counters, no pending or discarded attempts and no missing patch-0 observations. Not exhaustive input or path coverage. |
| `partial` | Some usable work remains, but collection, attempt accounting or completion is incomplete. Check limits, gaps and discards. |
| `unavailable` | No processed observation, no usable baseline, or a disabled or failed mutation phase. Do not assume the concrete result vanished. |

A producer's normal search cutoff is distinct from a verifier or mutation
wall-time cutoff. On an interrupted in-flight attempt, only acknowledged
frames count. A shutdown-only frame cannot create a reference or a rejection.
An absent evidence file is not generally an empty observation set. Preserve the
original progress and stop records so the reader can distinguish a documented
stop before the first commit from lost evidence.

## Inspect the underlying evidence

Use the installed renderer from the project root, substituting the actual run,
patch and attempt IDs. Omit `--patch` to see representative-group membership.

```sh
uv run binradar-evidence-to-text "$RUN/verifier.br" --patch 2
uv run binradar-evidence-to-text "$RUN/binradar.br" --iteration 17
```

`verifier.br` contains per-candidate aggregates. `binradar.br` contains
committed attempts with actual representatives, outcomes, compact branch
vectors and member IDs. A discarded attempt need not leave a frame. The
compact files use `BRDATAB1` framing with CRC-protected records. Debug text is
one-way output, not a replacement for the originals. [BRCH](capture.md) stores
per-hit inputs, not these outcomes.

The verifier format remains v1. Current `coverage-v9` requires mutation
frames v6 and feedback sidecars v5. Older v8 used v5/v4, and v5–v7 used
v4/v3. Read historical observations under their own policy; changing a
version label does not supply missing signals, callee sites or finding evidence.

Implementation: [reduction and report](../binradar/binradar_results.py), [compact formats](../binradar/binradar_evidence.py),
[renderer](../binradar/binradar_evidence_to_text.py), [concrete verifier](../binradar/binradar_verifier.py).
