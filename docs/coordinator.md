# Concurrent GPE subject coordinator

`coordinate` is an opt-in source-checkout workflow. It overlaps the existing
original-only concrete producer with neutral warming and GPE synthesis. The
ordinary selector and schema-3 runner remain available; campaigns default to
`staged`. Independent GPE FINAL verification is a separate step below.
Use matching BinRadar and `utils/taosc-llm` sources and the existing GPE native
peers. Native children run with the caller's permissions, not in a sandbox.

## Start one subject

Prepare `generate-concrete.env` in the init snapshot with ordinary
[concrete setup](workflow.md#prepare-and-select), then keep that snapshot immutable:

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental coordinate \
  --source "$INIT" --output "$SUBJECT_RESULT" --mode no-llm
```

The coordinator copies init inputs to a private workdir, runs concrete setup
there using the frozen `generate-concrete.env` rather than a stale source
`config.env`, and launches exactly one `binradar --generate-concrete` schedule. It waits
for the producer identity, runs the existing streaming observation planner and
builds selectable GPE generations from the admitted init destinations. Automated
no-LLM/LLM mode starts in init order and can try other actions when a firing guard
still crashes, an action lacks usable target evidence, or its search yields no
observed recovery. `--destination HEX`, a supplied `--generation`, and manual
mode pin the action: they never silently switch it. A changed action or plan
needs a fresh generation, not an epoch. `--observation-plan FILE` uses an explicit
plan instead of running discovery. Failed planning remains an infrastructure
failure; no failed analysis is replaced by an empty plan. An individual action's
build/evidence failure is recorded without discarding other usable actions.

Automatic exploration is deterministic and bounded to the first 16 admitted
actions. Applicable fixed guards receive a short preflight over at most two
already committed targets and two normals, representative first; absent normals
do not delay it. Preflight spends at most 16 cumulative host admissions and
leaves at least one for ordinary synthesis. Each preparation pass bounds its
post-build preflight to 60 seconds, 10% of remaining collection time, and the
remaining search allowance, whichever is smaller. Later lazy passes also account
for admissions already spent by completed action searches. Authenticated
normal firing or a complete nonempty target nonfire stops that unchanged guard
across equivalent pre-action contracts, not other guards. Trap vetoes remain
bound to their exact generation and survive the transition into full search.

A fixed-qualified action is tried first; other ties keep init order. Remaining
full no-LLM/LLM searches also run when no fixed template is applicable or fixed
trials are disabled. Each action gets a fresh generation and its own evidence
pool, resident, archive, candidate cache and journal under `destination-search/` in the run
directory. It borrows the **same original concrete schedule**, never starts a
second one, and cannot reuse another action's outcomes. Remaining subject time
and admissions go to the current priority action without a `1/N` split or a
reset per action. Later actions are built only when needed; a fixed-qualified
first action does not trigger speculative builds of the remaining destinations.
A lazy preparation request handles exactly one destination, even on build or
binding failure, and does not replace the initial selected generation.

When another action remains, a settled exhausted/abstained/admission-limited
search without an observed repair closes that action's admission prefix, drains
its warm workers and owned resident, and reconciles before returning. It does not
wait for the original concrete producer to exit or stop that borrowed producer;
the next action can consume the still-growing original stream. A repaired
incumbent keeps collecting. An in-flight assessment, stale-epoch result or
retryable operation deadline does not trigger a handoff. The action-local stop
reason is retained in `closure.action_stop_reason` across resume.
Late or excluded controls stay outside that action's claims. Observed recovery
requires a reconciled fired target-to-normal transition and no observed rejection
or trap; a required-case gap remains partial coverage rather than discarding an
otherwise qualified candidate. `evaluated` alone does not establish recovery.
Otherwise exploration continues without comparing scores across different scopes.
If no action recovers, the latest action with an eligible reconciled candidate
remains available with its actual failures and gaps, not a repair claim. A later
partial, empty or failed action cannot erase that earlier publication. The root
`destination_search.result_index` records the chosen action; its generation,
final epoch and paired record stay together, without comparing unlike scopes. Untried actions
at a budget cutoff are recorded by `destination_search.limited`; an unfinished
assessment remains a partial checkpoint, never a reconciled candidate. Each
reconciled action runs its paired hook before that action's resident is released,
even when the remaining budget cannot start another destination.

For a fresh generation, the frozen init `weakness` selects only the relevant
provider: `CWE-805` enables PLT heap bounds and candidate projection (`fits` guards),
`CWE-416` enables standalone-capable PLT lifetime tracking,
and `CWE-823` enables mapping permissions. To use QASAN freed-shadow facts,
explicitly build with `--lifetime --lifetime-source qasan` and supply the resulting
`--generation` with its `--concrete-run`. Other/missing weaknesses
add no providers. `--weakness` overrides this selection as well as the search
hint. A staged init `stack-size` supplies a decimal byte extent from 0 to
1,048,576 (missing means 0); later changes to the source snapshot are not imported.
Existing `--generation` artifacts are never rebuilt or enlarged by these hints.
Provider scopes and native-engine limits remain those of [GPE](gpe.md#provider-choices-and-limits).
Fresh lifetime/`CWE-416`/`CWE-805` generations and generations from a
`qasan-main-v2` concrete producer bind `qasan_system`: SYSTEM neutral and
candidate observations use that same QASAN engine, require the original exact
main-image fault PC for target alignment, and retain QASAN-normal outcomes and
normal firing separately. Missing QASAN evidence remains unavailable, never a
silent native fallback. Historical manifests without that binding keep their
native category-only semantics; create a fresh generation for QASAN SYSTEM.
The QASAN lifetime source additionally enables the matching runtime in the native
FUNCTION tracer. Its committed patch-0 attempt still supplies an independent
typed reference; a concrete fault PC never substitutes for it. This does not
establish universal allocator coverage, corpus parity or FINAL.

Planning starts when eight targets and eight normals are available, at 300 seconds
of concrete collection, or at collection closure, always requiring the reproduced
target. The planner's wait ceiling is the remaining collection budget, **not**
its 300-second start trigger. This permits a target arriving after 300 seconds
to start planning immediately; shortening the wait ceiling to 300 would instead
stop admission. The analyzer has its separate bounded planning budget.

Concrete, resident generation and search have independent process owners,
outputs, logs and scratch directories under `runs/<run-id>/`. The GPE resident
uses the matching `binradar.gpe_replay` path, not a legacy BRCH artifact. The
coordinator does not launch a second copy of the concrete producer's inner
schedule. Four bounded warm workers are the default. An independent persistent
search worker retains its artifact, archive and private evaluation cache across
epochs. The coordinator imports committed FUNCTION prefixes while the
[resident](replay.md) is still generating. Status requests transfer only appended
retained IDs after the first prefix; unchanged polls neither copy the full
inventory nor rescan historical frames. Each join pins its acknowledged prefix,
so later mutations enter a successor epoch rather than an in-flight comparison.

To consume an explicitly existing live producer and frozen generation:

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental coordinate \
  --generation "$GENERATION" --concrete-run "$RUN" \
  --resident-run "$RESIDENT" --output "$SUBJECT_RESULT"
```

These named producers are borrowed: no duplicate is started and they are never
signalled. Admission freezes at the subject cutoff. Instead of `--resident-run`,
supply `--source` to start a private matching resident, or explicitly select
`--system-only`. A missing/late resident is a visible FUNCTION gap, not a barrier
to useful SYSTEM search. A replacement parent cannot inherit old mutation IDs.
A borrowed inventory must have a matching replayable-prefix acknowledgement
before `T_collect`; READY is not required. Its frozen join may drain afterward.
No later inventory or reply received after cutoff can enlarge that scope.
A missing prefix remains an explicit FUNCTION gap. Owned producers instead
receive `stop-generation` and can publish their final prefix during the bounded
drain, without destroying the replay parent.

## Epochs and search

The original representative must authenticate the target identity and is warmed
first. The first epoch needs at least one usable neutral target; a representative
neutral timeout, drift or miss remains a case-local exclusion, not a barrier when
another target is usable. It starts on 32 usable SYSTEM cases, 120 seconds since warm startup,
a drained backlog after 30 seconds, or concrete closure. Normal controls and READY
are not prerequisites. `--first-cases`, `--first-wait` and `--drained-wait` change
these triggers independently of the planner's trigger.

At round boundaries, seal on 64 new SYSTEM or FUNCTION cases, at least 25% growth
with 16 new cases, or 300 seconds with changed evidence. First normals and the first
FUNCTION batch receive priority after a 60-second cooldown. `--epoch-cases`,
`--epoch-interval` and `--priority-cooldown` expose those thresholds. Idle ticks do
not seal epochs. Concrete closure is consumed once, not on every backlog
completion. Counts advance with committed case changes; only resume reconstructs
their baseline. A seal's counts/time are journaled before the pool handoff, and
recovery restores that baseline even while the original producer remains live.
Out-of-order completions enter the next explicit ID inventory, never an in-flight
report. Live and terminal FUNCTION imports advance at most 128 frames/cases per tick with an
elapsed budget checked between cases, committing before yielding. Search progress,
warm completions and stop requests continue between those batches.

Fixed templates precede manual/no-LLM/LLM fallback according to the existing
[GPE search contract](gpe-synthesis.md). Manual mode needs `--statement`; LLM mode
needs `--provider-env`. The model's tools, epoch handles and host-only execution
boundary are unchanged. Non-LLM search slices use 30 seconds by default
(`--search-slice`). LLM operations instead use `--llm-operation-timeout` (default
and maximum 3,600 seconds), always capped by remaining subject/search time.
An operation deadline is retryable; explicit abstention pauses proposals. Epoch
changes cancel the model operation and invalidate its old handles. The coordinator
rechecks the incumbent/diverse shortlist on scope changes. An observed optimum
pauses proposals, not collection. Later normals can
revoke fixed qualification. Confirmed traps remain generation-wide vetoes.

## Deadlines and budgets

| Boundary | Single-arm default | Paired first-arm default | Operation |
|---|---:|---:|---|
| `T_collect` | 6,300 | 3,150 | Stop owned producers cooperatively; stop new warm submission |
| Drain cap | 60 | 60 | Finish bounded in-flight work, record unwarmed and unavailable obligations |
| `T_search` | 6,900 | 3,450 | Stop proposals; pin the final shortlist and reconcile on the closing pool |
| First-arm reconciliation cutoff | 7,140 | 3,570 | Settle the first arm; paired execution retains the resident for the second arm |
| `T_end` | 7,200 | 7,200 | Persist result and release owned workers/parent |
| Cleanup reserve | 60 | 60 | Reserved inside `T_end` |

Use `--subject-timeout`, `--collect-until`, `--search-until`, `--drain-timeout`
and `--cleanup-reserve`. Boundaries are elapsed seconds from subject startup and
must satisfy `T_collect <= T_search < T_end`. For short experiments set all three
boundaries/reserves explicitly rather than using the two-hour offsets.
The coordinator can move `T_search` earlier using measured uncached case cost
and the sum of uncached SYSTEM/FUNCTION deltas for the current shortlist. The
reserve includes cleanup and is capped at `min(1800 s, 25% of T_end)` (never
shrinking a larger configured reserve). `T_collect` moves earlier as needed to
leave the configured drain before that search cutoff. The effective deadlines
are journaled, never moved later on resume, and reported in
`reconciliation_reserve`. Measurements use bounded counters, not repeated corpus
or candidate-cache scans; absent measurements retain the configured deadlines.

`--case-timeout` is preserved as requested, including values longer than the
drain allowance. Each submitted native warm execution is separately bounded by
the actual collection/drain and subject-cleanup deadline. A long configured drain is allowed; it cannot extend
`T_end`. Cutoff can shorten an already running watchdog, and workers are joined
and their native children reaped before the pool closes. Original labels and
immutable case/oracle identities remain those of [incremental evidence](incremental-evidence.md).
`--child-timeout` and `--attempts` bound the resident. `--normal-exit` supplies the
native SYSTEM exact-exit oracle only, not a functional correctness claim; QASAN
SYSTEM uses its QASAN-normal classification instead.

`--max-evaluations` defaults to 512 **cumulative host admissions**, including
interrupted evaluations. Completed report count, case executions and cache hits
are different metrics. A small allowance is reserved for final rechecks (up to
the shortlist size, capped at one quarter of the allowance). Final work shares
the same cumulative cap. A stopped assessment retains its cursor and temporary
gap rows as well as successful case-cache deltas; continuation uses its already
charged admission, including across restart. It never publishes incomplete
membership. Completing that assessment releases the temporary rows so an
independent recheck can retry a timeout. FUNCTION replay uses bounded batches
sized from remaining operation time and observed replay cost, not one socket
request per case. Ordinary search responses carry only status and IDs; full
reports stay in the archive.

Search time reserves at most one `--search-slice` initially. An acknowledged
completion settles actual elapsed time, refunding unused reserved time and
charging overruns. The larger LLM operation window is not charged up front.
Unknown/interrupted work retains at least its reservation on resume; evaluation
admissions are never refunded. Subject elapsed time includes downtime using only
the monotonic clock on the same boot. Wall-clock/NTP adjustments cannot stop that
run or reset its budget. A changed boot/host uses checked wall-time fallback;
negative fallback downtime and monotonic regression still fail explicitly. Final `budget.evaluations` reads the durable archive admission counter, not
the last polled progress snapshot.

At collection cutoff the GPE-only `stop-generation` control completes the current
native attempt and FINISH before READY; it does not destroy the replay parent.
A producer that cannot drain is terminated with explicit partial accounting.
A naturally completed concrete producer drains its already admitted warm backlog
before closure, subject to the same deadline. Temporary resident connection gaps
do not close collection early. The ready resident stays owned until reconciliation
and cleanup. Borrowed producers are not stopped. This is not a change to ordinary
resident clients. Collection closure is distinct from success: `failed`, an
unrequested `cancelled`, or an unexpected producer exit preserves committed
cases but adds a producer-domain gap. Such a result cannot claim complete
coverage merely because every retained case was usable.

## Resume and results

Repeat the same command/output to resume. `coordinator.sqlite3` binds arguments,
generation identity, epoch lineage, pending operations, process identities,
archive checkpoints and spent budgets. Automatic destination trials also freeze
the action order, prepared generation IDs, per-action limits and child journal
paths. Resume continues the same child before considering another action;
completed children are not rerun. Root budgets add the original preflight and
each child's durable admission/time totals exactly once, including interrupted
admissions. The root `destination_trials` and `destination_search` records expose
that provenance, while a selected candidate keeps its exact child publication
and original `concrete_run` paths. Active writers are excluded. Interrupted
host admissions remain charged even when no aggregate report was completed.
A lost original producer leaves its committed prefix partial; it is never
restarted into the same output. An interrupted launch recovers its recorded owner;
if ownership was never recorded, it fails explicitly rather than starting a
possible duplicate. A lost resident stays unavailable for divergent replay.
The same compatible archive/cache can still use authenticated evidence.
A completed subject returns its saved result without ingesting a larger corpus.

`--overwrite` starts a new run directory and journal while retaining old run
directories and unrelated files. It cannot replace an active writer or an input
tree. It does not publish any source checkout or run FINAL.

`result.json` distinguishes `evaluated`, `no_candidate`, `partial` and
`infrastructure_error`. Coverage and producer gaps are separate from candidate
selection. The final epoch includes all consumed committed obligations, including
unwarmed exclusions and unavailable producer-domain accounting. A deadline-limited
FUNCTION join preserves completed batches and pins the remaining retained IDs
without double-counting already admitted cases. A final-pool
winner requires completed reconciliation on that same scope. An interrupted
closing pass retains only a labelled checkpoint, never a stale final winner.
The search owner stops before a terminal partial/error result is persisted, so it
cannot publish a late candidate afterward. Infrastructure failures exit nonzero;
`no_candidate` is a completed quality outcome, not an execution failure. With
no completed host assessment and a pending proposal or exhausted admission/time
budget, reconciliation reports `partial`, not a completed empty search.

The selected action's `search/candidate.json`, `selector.json` and `candidate.brgm` refer
to the exact evaluated `.brgpatched` and descriptor; nothing is rebuilt. Every
publication has `verified=false`, with independent verification `not_run`.
Normal preservation beyond the admitted controls, provider coverage, campaign
comparisons, matched real-subject cohort acceptance, held-out functional checks
and [FINAL](verdicts.md) remain separate. Automatic retries do not establish
lifetime-provider parity or justify changing campaign defaults.

### Read saved results, paired execution, and independent verification

Run matched no-LLM and slot-gated LLM arms on one sealed final epoch and shared
resident parent (with separate private candidate caches) via:

```sh
uv run --project utils/taosc-llm taosc-llm-gpe coordinate-paired \
  --source "$INIT" --output "$PAIRED_RESULT" --provider-env "$PROVIDER_ENV" \
  --llm-slots 3
```

For automatic destinations both arms run on each attempted reconciled action,
using the same stopped-guard constraints, generation-specific trap vetoes and
sealed evidence. A repair observed by either arm can select that same action.
The second arm gets at most the action's no-LLM admission allowance and its own
remaining cumulative arm cap. Paired execution reserves second-arm time **before**
starting the no-LLM coordinator: at most half of `T_end - cleanup`, capped by
`--llm-timeout` plus a slot-wait allowance when slots are enabled (the smaller
of 300 seconds and 10% of usable subject time). First-arm collection/search
boundaries scale proportionally into the remaining time; explicit phase settings
are ceilings. Its search, drain and reconciliation cannot spend the reserved tail.
The LLM timeout is a ceiling, not a promise of additional time after slot waiting.
Both waiting and LLM execution still stop at the original `T_end - cleanup`;
neither an action change nor resume resets that deadline. The effective schedule
is recorded in `paired-result.json` under `budget.allocation`. Historical saved runs retain their original
schedule; use a fresh run or `--overwrite` to adopt the new reservation.
Each action's second-arm journal/cache/result survives resume. The root
pair selects matching generation and final-epoch records, including when both
arms retain an evaluated but unrecovered candidate. Each arm records the shared
`concrete_run` explicitly. Matched evidence is not a claim of equal CPU use or
independent FINAL success.

Independently verify a reconciled published selection without rebuilding
`.brgpatched` or reusing synthesis caches:

```sh
uv run binradar-verify-gpe --publication "$SUBJECT_RESULT" \
  --source "$INIT" --output "$VERIFY_OUT"
```

`binradar-verify-gpe` emits `gpe-final.json` (`gpe-verification-v1`) and
`gpe-final.sbsv` into the fresh `--output` directory, leaving `result.json` and
`candidate.json` untouched (`verified=false`). Use `--held-out DIR` for optional
held-out inputs and `--concrete-engine qasan|native` (default `qasan`). Normal
preservation, held-out normal completion and repairs require usable evaluated
evidence; runtime errors and incomplete channels remain gaps, not successes.
Authenticated firing/traps remain separately visible. A runtime error cannot be
made normal by selecting its exit code with `--normal-exit`.

Set `BINRADAR_QASAN_QEMU` before starting the host to select a QASAN executable.
Relative overrides resolve against that host's initial working directory before
private worker directories are entered. Concrete, planning, generation and search
children inherit the same absolute selection; its resolved `libqasan.so` supplies
both preload identity and `AFL_PATH`.

To run an opt-in incremental GPE campaign alongside the existing staged default,
pass `--workflow gpe` (with optional `--paired`, `--subject-timeout`,
`--cpu-cap`, `--memory-cap-bytes`, `--disk-cap-bytes`) or use the benchmark
recipes `experiment-gpe` / `experiment-gpe-paired` (and their `-tmp`/`-tmp-bug`
variants).

Collect an existing subject output, paired run, standalone GPE publication, or
independent verification directory:

```sh
uv run --project utils/taosc-llm taosc-llm-collect-results \
  --run-dir "$SUBJECT_RESULT" --format json --output -
```

The collector distinguishes GPE subject results, paired runs, publications, and
independent `gpe-verification-v1` FINAL records from legacy ERM results and
Single mutation checks. It reads saved metadata only: no target, resident,
evaluator or provider is started. Synthesis records remain `verified=false`;
only an independent `gpe-final.json` can report `verified=true` and
`final_observed=true`. Missing or inconsistent records remain collection errors
rather than successful empty results.

Use [campaign comparison](campaign-comparison.md) (`experiment.py compare`) to
check declared budget/resource parity and inspect measured `resources.json`
summaries across staged and GPE campaigns before changing ordinary defaults.
