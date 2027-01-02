# From a known failure to a selected patch

Suppose a file reproduces a failure in a library, but the application can
recover by taking an error edge at the caller. The **fault** tells you what
must stop happening. The **site** is where a guard can run. The **destination**
is where execution continues if the guard fires. These are three different
identities. A correct guard paired with the wrong destination can still crash.

This is the current Single-first workflow. The [standalone guard language](gpe.md)
does not change the commands or the accepted workdir formats.

## Choose the stage by the evidence you have

| Starting point | Next operation | What you get |
|---|---|---|
| Original binary, invocation and representative failing input | `taosc-init` | Original image and traces, `patch-location`, ordered `destinations`, `weakness`, `patch-format` |
| Original and site, no patch yet | `binradar-setup --generate-concrete` then `binradar --generate-concrete` | Original-only corpus and its execution identity |
| Complete init and a matching corpus | `binradar-select-patch` | New selection workdir with `patch-selection.json` |
| Selected fixed patch (Single) | Check the selected artifact against state mutations | Mutation result for that fixed artifact, not FINAL |
| Selected expression family (ERM) | Optionally [plan observations](observations.md), then [synthesize](synthesis.md) | Candidate, not a verification result |
| Workdir with supported candidate artifacts or sources | [Ordinary setup](patch-formats.md) and `binradar` | Verification evidence and [FINAL report](verdicts.md) |

A classic workdir that already contains candidates can go directly to ordinary
setup. An ERM **selection** without a candidate cannot. Native programs run
with the caller's permissions; a separate working directory is not a sandbox.

## Prepare and select

Use a matching concrete QEMU and `libqasan.so` throughout init, collection,
selection, SYSTEM evaluation and FINAL. Set `BINRADAR_QASAN_QEMU` before launching
BinRadar to select another engine; its runtime is resolved beside the real
executable or under that prefix's `lib/afl/`. Rewritten E9 artifacts require
`--e9-original-entrypoint` to preserve their authenticated original entrypoint.
An older engine lacking that option fails explicitly, rather than dropping it
or treating missing outcomes as normal. Changing engine/runtime bytes requires
fresh init and producer evidence, not relabelled historical workdirs.

From the repository root after init, set `SUBJECT` to the directory containing
`config.env`, `INIT` to the init workdir and `RUN` to a **new, unused** output
path. Keep the original, invocation and representative bytes fixed.

```sh
uv run binradar-setup --generate-concrete -c "$SUBJECT" -w "$INIT"
uv run binradar --generate-concrete -w "$INIT" --output "$RUN"
uv run binradar-select-patch --subject "$SUBJECT" --workdir "$INIT" --concrete-run "$RUN"
```

`--output` on `binradar` **replaces** an existing directory. Omit it to allocate
a numbered run and pass that exact directory to the selector. The selector
publishes to `INIT-patch` by default and refuses an existing destination unless
`--overwrite` is requested. Do not replace a corpus still referenced by a
selection. To audit a saved selection without executing a guest:

```sh
uv run binradar-select-patch --strict-verify --workdir "${INIT}-patch"
```

This audits sources, hashes and recorded evidence. It does not independently
verify the repair. Ordinary reload checks local structure and required artifacts
without rehashing the entire source corpus.

## What counts as an input?

The original-only producer uses `BINARY`, `TEST_CMD`, `POC_INPUT`, `POC_DIR`
and `patch-location`. It splits the argument template before substituting `@@`.
It does not need a destination, predicate or patched executable. It writes
`generate-concrete.env`, not the ordinary `binradar.env`.

After the original probe, three producers normally run concurrently while the
minimizer consumes published inputs. `--seq` runs the producers sequentially
before minimization. The main CLI's `-t` budget defaults to 7,200 seconds per
producer; `0` means unlimited, **not** skip. This is a search budget, not a
minimum required corpus size or an end-to-end deadline.

The minimizer gives the representative input priority, deduplicates by SHA-256
and retains usable executions that **hit the site**. It does not shrink inputs
or deduplicate equivalent program states. Look for:

- `original-identity.json`: binary, original digest, invocation, site and
  representative input identity.
- `minimizer.sbsv`: original baseline, one `original-result` per retained input
  and a `done` or graceful `wall-time-reached` terminal marker.
- `minimized/`: the retained input bytes. A manifest without its files, a
  changed digest or an interrupted log without a terminal marker is not a
  completed run.
- `concrete-watermark.json`: on new runs, the published committed prefix.
  It binds the execution identity, run ID, committed count, log byte offset
  and prefix digest. The first representative commit is published immediately;
  later commits are batched at 16 inputs or five seconds, and at closure.
  An unchanged prefix is not rewritten as a heartbeat.
- `concrete-producer.json`: startup/termination diagnostics before the first
  watermark. A failed or cancelled PROBE stops a waiting streaming planner
  without waiting for its full timeout. This file is not input evidence or a
  substitute for a completed manifest.

### Planning while collection continues

The independent [observation planner](observations.md#plan-from-a-live-concrete-run)
can consume committed prefixes with `--stream`. It does not read unpublished
rows, partial lines or orphan files. A snapshot pins an exact boundary and case
IDs; later inputs do not change the planning sample. Diagnostic-only try/skip
logging does not advance an active watermark. A later input commit authenticates
all intervening prefix bytes; closure and identity invalidation publish immediately.

A producer failure leaves the last committed prefix explicitly partial. Identity
invalidation makes it unusable. A restarted consumer can restore its pinned
cursor; rerunning the producer creates a new run identity, not a continuation
of the old stream. Do not replace a live producer's output. New native streams
also bind the concrete engine/runtime and execution settings. Incremental reads
validate new inputs rather than repeatedly rehashing the corpus. Completed-run
loading parses the log once, including watermark verification. Cursor recovery
ignores metadata-only permission/link changes and rechecks content only when an
input's recorded file version changed. Ordinary metadata checks are not a
continuous audit of already consumed bytes. Missing or unusable representative
inputs retain their specific diagnostic instead of a generic watermark mismatch.
Read-only local stage evidence may use symlinks; the resolved file must still have
valid content and matching artifact identity. Missing, malformed or changing
evidence remains an operational failure.

The selector and existing synthesis runner still require completed evidence.
A watermark is not a completion marker, and interrupted historical runs without
one do not become streaming inputs. Early planning does not start synthesis or
change candidate verification.

The representative must be present with a consistent, valid concrete crash.
Its fault identity defines the target class, not the address of the patch or
an arbitrary first crash. A successful producer exit does not guarantee this
requirement: the representative may never have reached the site.

## Frozen SYSTEM inputs

GPE campaigns can collect original inputs once and reuse a finite input supply
in independent experiments. Staged remains the default; frozen inputs do not
select paired execution or SYSTEM-only search.

From `benchmarks/`, `benchmarks/loftix/` or `benchmarks/arvo/`:

```sh
just experiment-gpe-tmp workdir-inputs --collect-only --collect-timeout 7200 --jobs 50
just experiment-gpe-tmp workdir-study --frozen-from workdir-inputs --freeze-at 1800 \
  --subject-timeout 3600 --jobs 50 --llm-jobs 10 --llm-slots 3
```

The regular and temporary GPE wrappers accept the same controls. For both GPE
and staged campaigns, `-tmp` and `-tmp-bug` (including paired variants) first
build QEMUAFL and `libqasan.so` **inside Guix** from the current tracked sources
in `utils/binradar-aflplusplus`. Initialize the recursive submodules first.
Guix reuses an unchanged build. Local build products are ignored. An explicit
`BINRADAR_QASAN_QEMU` instead selects an existing executable and its matching
runtime; unset it to use the Guix build. There is no fallback on build failure.

The wrapper resolves Taosc with `guix shell taosc` and checks its actual QASAN
pair before dispatch. Until `Temporary QASAN packaged pair` appears, no campaign
jobs have started and `--collect-timeout` is not running. To check package
setup without starting collection, run `just experiment-gpe-tmp --help`.
Use a fresh workdir when switching from a host build to a different Guix build.

Collection runs exactly `taosc-init` then `br-gen-con`, advancing only after recorded
success. It does not configure a model, plan observations, select a patch,
synthesize, warm inputs or reserve FINAL time. `--collect-timeout` is a positive
integer producer limit, default 7,200 seconds, not an exact corpus duration.
Only an explicitly supplied `--subject-timeout` additionally limits the whole
collection subject, including init and cleanup. The receipt records requested
and effective limits, measured duration and the actual outcome. Explicit execution
overrides are applied to concrete setup, not merely recorded as shell settings.
Observation controls needed by later consumers are retained separately from the
original-only environment. Process completion, corpus usability and cleanup have
separate receipt fields; a failed/missing representative never counts as a
completed corpus. Existing receipts must match the current producer identity.
Collection checks the committed log and representative bytes within the subject
deadline. It does not reread every retained file: selecting a view authenticates
its payloads. Preserve the allocator call/return files, `static.calls`, QASAN
log and probe results. Unrelated trace diagnostics are not inputs to new views.

Collection-only requires a fresh source output. Ordinary staged `br-gen-con`
retry remains available for an inactive, unpinned source, including after setup
failure. A frozen collection receipt or adjacent source-pin marker protects saved
bytes from replacement; choose a new source workdir instead. The small pin and
ownership lock live beside the resolved source, not in its input/log tree.
Interrupted admissions keep their own reservation until resumed. A rejected
cut does not permanently pin an otherwise reusable staged source or release
another attempt's reservation.

`--frozen-from` resolves inside **each subject**, including combined campaigns;
it names the init workdir containing `out/br-gen-con`, not a standalone
`minimized/` directory. Keep its original binary, invocation, representative,
site, destinations, configuration, trace and probe metadata. The positional
workdir is a separate consumer output; it need not have an init. A missing
source is an error, never an instruction to start a producer. Compatible
completed historical sources need no new collection receipt.

`--freeze-at` selects an inclusive ordered prefix at experiment startup. Decimal
seconds must be exactly representable in milliseconds. Omission selects all
admitted originals. The time basis, `minimizer-result-ms-v1`, is the original
result's logged milliseconds since minimizer construction, **not** discovery,
file mtime or live publication time. Ties are included. The first result beyond
the cut closes membership; a later clock regression cannot reopen it. A cut
before the authenticated representative is `representative-outside-cut`.
PoC-only views and zero normal controls are legal but establish nothing about
normal behavior. Missing required timing is a gap, not a guessed timestamp.

Each attempt pins `frozen-view.json` and a checksummed selected-row inventory
before fan-out. Input bytes stay in the source. Admission authenticates the
parent boundary and selected payloads; synthesis does not open excluded payloads.
Resume restores that exact view, never enlarges it or follows new producer rows.
A recorded admission intent can finish after interruption before or after inventory
publication. A committed view awaiting its attempt link is authenticated and reused,
not reselected. Changed source/cut requests require a new attempt. Changed evidence
is an error. An active writer cannot supply a frozen archive;
use live consumption instead. Failed, cancelled or interrupted watermarked
prefixes may remain usable **partial** evidence, not successful collection or
complete FINAL. Interrupted legacy logs remain unavailable.

Each arm independently plans observations, builds destinations, warms SYSTEM
inputs, generates FUNCTION inputs and evolves its own sealed epochs. Builds and
residents read the same immutable init; only configuration and scratch are private,
without copying its binary, PoC directory or trace tree. A nonempty observation
plan is bound after its saved references are finalized. Embedded publications
rebase their references to the containing result without modifying the original
standalone publication. Closing the offered input list does not stop resident generation or warming. Equal input
supply is not equal usable evidence, paired scores or proof of repair.

For independent arm windows without sibling queue contention:

```sh
just experiment-gpe-tmp workdir-enum --frozen-from workdir-inputs --freeze-at 1800 \
  --no-llm --subject-timeout 3600 --jobs 50
just experiment-gpe-tmp workdir-model --frozen-from workdir-inputs --freeze-at 1800 \
  --from-stage gpe-llm --subject-timeout 3600 --jobs 50 --llm-jobs 10 --llm-slots 3
```

A cut selects data; it neither spends nor credits the consumer budget. The full
`--subject-timeout` covers synthesis, including admission, planning, warming,
search, reconciliation and cleanup. There is no independent evaluation stage.
Two arms in one subject still share its hard end, so downstream queue wait can
consume time. Only LLM stages take `--llm-jobs` slots; actual model calls use
`--llm-slots`. Reports separate source cost, consumer time, offered scope and
actual arm scope. Missing timing measurements remain unknown.

For [separate evaluation](coordinator.md#evaluate-a-saved-attempt), the verifier's
`--verify-frozen-tail` requests a temporal holdout **after** candidate selection
and in-scope verification. It requires a timed cut.
It preserves original target/normal/other-crash labels, never trains on the suffix,
and keeps its counts and verdict separate. A failed or unavailable requested tail
cannot become overall success. This is a temporal split, not an independent corpus.
See [coordinator operation](coordinator.md) and
[comparison limits](campaign-comparison.md).

## What the selector decides

The selector first reobserves original target cases. **At least one target
must reproduce at the site**, even for ERM preparation. It preserves the
producer's labels: a replay that drifts does not turn a target into a normal.
It considers the full corpus, not the observation planner's limited sample.

| Original class | Required result in a fixed trial |
|---|---|
| Same target fault | Acknowledged normal outcome **and** an observed repair branch |
| Normal control | Acknowledged normal outcome and no repair branch on any hit |
| Different crash | Diagnostic only; neither proof of repair nor a veto |

A known rejection wins. A timeout, drift or missed site remains a gap, not a
pass. A fixed trial needs at least one observed repair. Per-case gaps can
coexist with an accepted trial; exhausting the shared evaluation deadline on
required cases cannot establish one. An early rejection can leave later cases
unexecuted. Inspect the evidence counts, not just the selected family.

**Zero normal controls is allowed**, reported as `no-normal-controls`. It
establishes nothing about normal behavior. For example, an unconditional jump
can appear to fix the only target while skipping useful work on every normal
visit. Keep known normal counterexamples and independent functional tests.
A non-crashing exit alone does not establish correct output.

### Why another destination may not help

- A complete all-zero target vector or a proved normal activation is a
  property of the fixed guard up to the first transfer. A new destination
  cannot change that first decision. Stop trying this guard at the site.
- If the guard fired but execution still crashed, another permitted recovery
  edge can matter. A build failure or missing vector proves neither case.
- For ERM fallback, prefer an upstream destination with observed target repair,
  no rejected target and no observed other crash on required cases. Otherwise
  prefer the first without such an other crash, then the first upstream choice.
  A destination of zero selects an exit action, not a disabled guard.

The current selector tries supported fixed templates first. If none qualifies,
CWE-805 uses allocation-aware ERM; other supported inputs use generic ERM.
A failed fixed trial does not preclude synthesis. A fresh schema-5 selection
records `target-normal-v2`, `normal_controls` and `verified=false`. Historical
schema-4 ERM evidence retains its own policy; old Singles require reselection.

Implementation: [selector](../binradar/patch_selection.py), [init adapter](../binradar/taosc_adapter.py),
[producer orchestration](../binradar/cli.py), [minimizer](../binradar/binradar_minimizer.py).
