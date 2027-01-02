# Choosing and freezing observations

Two visits to a patch site can have identical scalar registers but different
outcomes. For example, `rdx` may contain a requested length while the capacity
is a field of an object reached through `rdi`. A comparison using only `rdx`
misses that difference. An **observation slot** describes how the guest can
obtain the field *before* the patched instruction. The predicate can read a
slot, not choose a new memory address.

Three operations are easy to confuse:

1. **Discovery** is optional offline analysis of the original program. It
   proposes extra inputs and does not run candidate patches.
2. **Freezing** binds a specific list of slots to an artifact. Zero additional
   slots (`K=0`) is a supported configuration.
3. **Capture** records the status and value of each frozen slot at each hit.
   A plan is not a capture. A slot that looked useful in analysis may be
   unavailable on a later run.

The current staged workflow plans for a selected ERM family before building
its neutral cached artifact. A selected Single does not acquire slots from an
ambient plan. In [GPE/1](gpe.md), the host's site input plan also declares
instruction operands and providers. Those declarations do not themselves
require discovering extra `obs[]` slots.

## Run the independent planner

From the project root, use the original x86-64 ELF, original-image patch and
reference PCs in hexadecimal, the completed [original-only run](workflow.md)
and a fresh analysis directory:

```sh
uv run binradar-plan-observations \
  --binary "$ORIGINAL" --patch-location "$SITE" --fault-reference "$FAULT" \
  --concrete-run "$RUN" --output-dir "$ANALYSIS"
```

`--config` accepts the subject's `config.env` for observation limits. For an
isolated analysis instead of `--concrete-run`, supply repeatable `--crash-input`
and optional `--normal-input` arguments with `--test-cmd`. The first crash input
is the representative. An explicit input list does **not** establish the
producer binding required to import a plan for a selected run.

The standalone CLI takes an original and a corpus, not a selection workdir.
The subject recipe `just post-patch plan workdir-patch` resolves the selection
through the synthesis runner. Use that path for a prepared synthesis run.

### Plan from a live concrete run

New original-only runs publish committed input boundaries while collection is
active. Start the independent planner against that run in a separate process:

```sh
uv run binradar-plan-observations \
  --binary "$ORIGINAL" --patch-location "$SITE" --fault-reference "$FAULT" \
  --concrete-run "$RUN" --stream --output-dir "$ANALYSIS"
```

With `--stream`, `--fault-reference` may be omitted: the authenticated committed
representative supplies the concrete target fault. Missing or empty init
`trace/crash.address` is not a planning failure when that evidence exists.
Non-streaming invocations still require an explicit reference; neither path
invents an address or substitutes an empty plan for a missing target.

The planner waits for a consistent representative target crash at the site,
then pins one prefix when **eight distinct targets and eight normals** are
available, **300 seconds since concrete generation started** have elapsed, or
collection closes. In `--seq` mode, the 300-second planning window starts when
minimizer admission begins, not before the sequential producers; a long producer
phase therefore cannot immediately freeze a PoC-only sample. Counts and closure
can still trigger earlier. The actual generation start remains recorded.
With a supplied remaining subject budget, the timer is
`min(300, 0.75 × min(wait-timeout, subject-timeout))` seconds, leaving an analysis
window for short subjects. The timer relaxes population counts, never the
representative prerequisite; a later usable target can still trigger before the
hard waiting bound. The representative counts once. Other crashes do not count.
A timer can trigger without another commit; if it fires before a target exists,
the first subsequent usable target can satisfy the prerequisite. Native target
reproduction remains required during analysis. No normals is allowed for
**target-only discovery**, not a normal-preservation claim.

`--wait-timeout` bounds waiting (default 7,200 seconds), independently of the
analysis `--timeout`. `--subject-timeout` optionally supplies the remaining
subject budget at planner entry. Analysis defaults to 1,800 seconds; an explicit
`--timeout` is honored up to the existing 3,600-second limit in both modes.
When `--subject-timeout` is supplied, an explicit analysis timeout is capped by
actual remaining subject time; the default analysis allowance is at most one
quarter of that remainder. A solo representative probe receives the available
aggregate trace allowance rather than a worker-divided share. These two options require `--stream`.
Closure without a target or an expired wait records the missing prerequisite;
it does not produce an accepted empty plan or claim `target_only=true`.
Producer startup failure is reported immediately even before a watermark exists.

`concrete_snapshot` records the pinned identity and boundary and exact
`available_ids`, `sampled_ids` and `usable_ids`. The same inventories and
per-class counts are exposed in `corpus_inventory` and `corpus_counts` when
collection starts. Later inputs, including late normals, do not change this
sample. Producer identity invalidation still rejects the plan. A same-size log timestamp
change alone does not invalidate evidence: the reader checks the pinned bytes
against their published digest, without admitting the uncommitted tail or
rehashing retained inputs. Changed committed bytes, replacement and truncation
remain errors. A subsequent producer failure does not turn an already committed
prefix into a completed run.

This is a standalone planning interface. It does not start a coordinator,
synthesis, GPE setup or resident replay. Streaming plans bind a prefix rather
than the entire completed manifest and are **not accepted by the existing
post-selection synthesis runner**. Use the completed-run invocation above for
that workflow; historical runs without a watermark remain completed-only.

### Plan from a saved frozen input view

Use `--frozen-view /path/to/frozen-view.json` instead of `--stream` to plan
against an already admitted, immutable SYSTEM input selection. `--concrete-run`
may be omitted; if supplied, it must name the view's physical producer. The
representative provides the fault reference when `--fault-reference` is omitted.
There is no population threshold, producer startup, polling or arrival timer:
all offered inputs are eligible immediately. `--subject-timeout` can bound the
remaining consumer allowance; `--wait-timeout` is live-only.

Only selected rows enter classification, sampling and diagnostic `K=0`
admission. Planning reads inventory metadata and checks payloads as it stages
the sample, without rescanning all offered files at startup and exit. Excluded
inputs are not opened or used as normal controls. Plans
retain the view reference and semantic binding as well as the physical source,
original IDs and available, sampled and usable inventories. Building or reloading
a generation requires the same selection, including its requested cutoff: a
later cut on the same original cannot import the earlier attempt's plan, or
vice versa. An unchanged input list is not evidence of complete warming or a
repair; FUNCTION generation and independent verification remain separate.

### Which cases matter?

The planner authenticates the concrete corpus and takes **up to 32 target
crashes and 32 normals**. Within each class it puts the representative first,
then uses numeric case ID. It interleaves the two classes. Other crashes are
not contrast cases. This is a cap, not a quota or a diversity guarantee.

The representative probe establishes the native tracer's fault identity. The
concrete and native PCs are not assumed identical. At least one usable target
analysis is needed for discovery. A normal-free run can still find direct
fault dependencies, but cannot measure how they separate the two populations.
A normal-only run cannot supply a target.

By default a primary replay uses `MALLOC_PERTURB_=85`. Targets supply full
traces; normals supply snapshots. `--require-stability` adds a perturbation
partner for matching visits. A partner is a stability check, not an independent
fault oracle. A complete, framed exact finding can end analysis before guest
termination; the later process outcome remains unknown. Telemetry, incomplete
records and timeouts alone are not trace evidence.

## How a slot earns its place

1. Trace the dependencies of a finding back to the relevant patch visit.
   Data, address and control dependencies matter. Bytes first supplied by a
   later read cannot be recovered from the earlier state.
2. Look for bounded paths from the state at the patch: a register, a stack
   root, a global or the last observed allocation at a particular site. A
   direct global uses an image-relative address. Chains have at most four
   offsets. Slot widths are 1, 2, 4 or 8 bytes with explicit signedness.
3. Evaluate each candidate on retained visits. Missing snapshot bytes,
   unresolved lifetimes, unsupported allocator hooks and inconsistent paired
   values cannot authorize a slot. A known data status is different from
   missing evidence.
4. Prefer slots separating targets and normals with identical scalar register
   states, then slots separating cases across the population, then relevant
   direct-fault context. Remove duplicate observations. At most 64 slots are
   frozen; this limit is unrelated to the 64 sampled inputs.

If normal and target visits still have the same available inputs, more
expression search alone cannot distinguish those visits. Check the site and
when the needed data becomes available before increasing analysis budgets.

## Stack values in GPE

The planner samples up to 4 KiB starting at the pre-instruction `rsp`. It looks
for values the fault depends on, not every word in that window. For example,
a four-byte field at `rsp + 40` can become a `deref_chain` with register root
`rsp`, `offsets: [40]` and `width: 4`. A `stack` **root** instead means the
stack cell holds a pointer that the observation follows. The planner also
checks indirect paths to a stack field: their targets can move between visits
even when the registers do not. Missing snapshot bytes are not evidence that
a guest read failed.

A useful local value need not occur in the dependency trace. For example, a
caller may retain a dimension that an external library does not read from the
caller's stack. Ordinary discovery cannot offer that field merely because it
was present. Inspect `unresolved_origins` and the actual slots before attributing
a missed guard to synthesis.

### Offline allocation-aware supplement

An explicit analysis API opt-in can supplement a completed ordinary plan with
at most two unsigned stack observations. This is for offline comparison of
recorded traces, not a campaign default or a new CLI setting. It requires an
exact primary heap-buffer-overflow finding with an access width greater than
eight bytes, and an already retained allocation-bound recipe resolving to the
same live object through a supported allocator route. A scalar instruction's
one/two/four/eight-byte width is not a dynamic count; an unresolved slice does
not make it one. Original unresolved diagnostics remain intact. Missing fault
identity, uncertain lifetimes and unsupported routes do not authorize enrichment.

The supplement looks only for initialized, complete four- or eight-byte cells
in the captured readable RSP prefix (at most 4 KiB) whose value times 1, 2, 4 or 8
exactly equals the recorded access width. Evidenced pointers and address
fragments are excluded. Every proposed recipe must remain a complete,
initialized, non-pointer scalar on all retained visits and agree with supplied
stability partners. Existing fields, IDs, groups and hooks are preserved; an
empty plan or exhausted slot budget is not enlarged. The complete supplemental
batch is appended only after a final deadline check; interruption keeps all
ordinary slots without a partial addition. No-match inputs keep the ordinary
plan unchanged.

Width matching is a discovery hypothesis, not a proved dependency or a repair.
In particular, a normal input with the same count and capacity still activates
the same scaled bound. Case-level support, directional target/normal activation,
unknown evidence, fault-time metadata and patch-time remaining capacity are
reported separately by the offline caller, never as runtime fields. Contrast
compares common case support within each bound recipe; an unavailable alternate
bound cannot erase another recipe's known normal controls. The frozen
plan contains only ordinary observation recipes; deployed guards cannot query
fault reports, case labels or the sampled stack window.

The [coordinator](coordinator.md) records only the selected values and statuses
in the ordinary `obs[]` slots, not the sampled window. If the field above is
unsigned slot 3, `if (valid(obs[3]) && rdx > obs[3]) goto error_handling;`
branches only when a known capacity is smaller than the request. If the slot
is unreadable, this guard leaves the original flow unchanged. Nearby bytes
cannot be queried later. A new observation requires a new generation and new
evidence. An empty raw stack does not imply an empty observation plan.

## Read `observation-plan.json`

| Field or result | Interpretation |
|---|---|
| `corpus_counts` and `collection.cases` | Available, selected and completed cases differ. Inspect exclusions and attempts by class. |
| `analysis_status=ok` | Use the actual slot list. This is not a repair verdict. |
| `no_additional_separating_slot` | The analysis did not select an extra slot. Existing registers may suffice, or the measured states may be indistinguishable. |
| `analysis_completeness=partial` | Some discovery work or origins remain unresolved. Retained slots still require complete evidence for their own origins. |
| `k0_fallback=true` | Explicitly admitted empty diagnostic plan for SYSTEM-only execution, requiring an authenticated original target and a supported generated diagnosis. A separate admitted copy preserves every original diagnosis, timeout and inventory; it does not supply missing observation evidence. |
| `slots` | Consecutive IDs from 0; inspect root, offsets, width, signedness and separation before relying on a slot. |

Generated fallback admission checks the representative probe and excluded
cases' required attempts, not just the summary status. A finished collection
may retain terminal input-worker timeouts, including a representative-probe
timeout or all sampled inputs timing out, under a supported diagnosis such as
`native_reference_unavailable`, `missing_target_crash` or a capacity limit.
Only explicit input-timeout causes qualify as diagnostic gaps; process/storage/
integrity failures, unfinished or malformed records, whole-planner expiry,
foreign bindings and nonempty diagnostic slots still refuse fallback. Partial
timeout telemetry is not a completed capacity finding and is never relabelled.
A completed retry or a retained exact finding remains usable despite an earlier
timeout; timeouts alone never become successful observations or usable cases.
The admitted copy adds `k0_fallback=true` without changing the source diagnostic,
its records or coverage. It authorizes only SYSTEM execution: fresh FUNCTION
inputs, independent warming and candidate evidence are still required, and
`verified=false` and independent FINAL acceptance remain unchanged.
The original diagnostic is retained even when fallback is refused.
A staged `--prepared-run` reuses the inventory-bound admitted plan saved with
the runtime, not the original diagnostic analysis file.

The default total deadline is 1,800 seconds, with up to four workers and a
60-second first pass per case. Default limits include two million events,
65,536 objects, 8 MiB of initialization shadow and a 256 MiB aggregate trace
budget. A limit can reduce discovery coverage; raising it cannot create a
missing dependency or establish allocator coverage.

## Use a slot safely

Each runtime observation has a status: `OK`, `NULL`, `UNMAPPED`, `FREED` or
`OOB`. Non-OK payloads are stored as zero, **not** a measured zero. Reading
such a value traps. Test availability first and choose what absence should
mean. In the current generic **safe** predicate syntax:

```text
valid(o0) && o0 > 0
```

If slot 0 is unavailable, the expression is false without reading `o0`, so
this safe predicate requests the repair. Reversing the operands would trap.
In the standalone **error** language, `valid(obs[0]) && obs[0] > 0` instead
leaves the original flow unchanged when the slot is unavailable. These are
not interchangeable predicates.

Setup validates the original digest, site and plan and emits `brobs_plan.inc`.
For a frozen source, it finalizes the saved view reference before computing the
canonical plan SHA-256/CRC. Instrumentation, sidecars and reload use that same
saved content, including for deeper destination directories. Copying a nonempty
plan and then changing its reference without rebuilding its binding is invalid.
The artifact's `.brobs.json` binds the original and instrumented binaries and
the authorized read probe. Slot reads are made in the guest; offline consumers
use captured bytes, never guest addresses as host pointers. Validity alone does
not certify initialization or global lifetime coverage.

After changing a plan, rebuild the relevant artifact, manifest and sidecars
and recollect [captures](capture.md). `--generate-concrete` cannot activate a
plan. For neutral ERM preparation use `binradar-setup --generate-binradar` in
its own workdir; ordinary verification needs ordinary setup.

Implementation: [collection](../binradar/plan_observations.py), [analysis and ranking](../binradar/observation_analysis.py),
[plan validation](../binradar/observation_plan.py), [guest reads](../resources/patches/br-observation.h).
