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
plan instead of running discovery. `--allow-k0-fallback` permits a separately
admitted empty plan only for an eligible completed generated diagnostic with an
authenticated original target. It retains the diagnostic, reason and exact source
inventories and restricts owned execution to SYSTEM. A terminal sampled-input
timeout does not veto an otherwise eligible diagnostic fallback; it remains a
case-local diagnostic, never successful evidence. Ordinary successful K=0 is
not fallback. Direct analysis and unmarked imported diagnostics remain strict;
whole-planner execution failure, unfinished analysis or planner expiry cannot
authorize fallback. An individual
action's build/evidence failure is recorded without discarding other usable actions.

Automatic exploration is deterministic and defaults to the first 16 admitted
actions. `--max-destinations all` admits the full ordered action inventory;
a positive limit selects its prefix. Untried destinations retain a reason rather
than counting as evaluated. This is independent of the preflight sample and
host-evaluation cap. Applicable fixed guards receive a short preflight over at most two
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
reset per action. Native builds use the remaining collection deadline, capped by
the configured planner/build timeout; later builds are not repeatedly restricted
to an arbitrary quarter of that remaining time. Later actions are built only when
needed; a fixed-qualified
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
partial, empty or failed action cannot erase that earlier publication, including
an eligible paired LLM candidate on an earlier action. Fixed guard-wide stops
propagate to later equivalent pre-action contracts; fixed-only diagnostics skip
remaining builds when no applicable unstopped guard remains. The root
`destination_search.result_index` records the chosen action; its generation,
final epoch and paired record stay together, without comparing unlike scopes. Untried actions
at a budget cutoff are recorded by `destination_search.limited`; an unfinished
assessment remains a partial checkpoint, never a reconciled candidate. Each
reconciled action runs its paired hook before that action's resident is released,
even when the remaining budget cannot start another destination.

For a fresh generation, the frozen init `weakness` selects only the relevant
provider: `CWE-805` enables PLT heap bounds and candidate projection (`fits` guards),
`CWE-416` enables standalone-capable PLT lifetime tracking,
and `CWE-823` enables mapping permissions. `--lifetime-source qasan` explicitly
selects QASAN freed-shadow facts for applicable fresh lifetime generations,
including each lazily selected action. Alternatively, build with
`--lifetime --lifetime-source qasan` and supply that immutable `--generation`
with its `--concrete-run`. Selecting QASAN as the SYSTEM or FINAL oracle alone
does not select shadow lifetime. Other/missing weaknesses add no providers;
a lifetime override on a nonapplicable subject is reported as such. `--weakness` overrides this selection as well as the search
hint.

Fresh GPE preparation uses [selected stack observations](observations.md#stack-values-in-gpe)
only. It neither measures the stack nor imports an init `stack-size` file.
The first action, later destinations and both arms use the same frozen slots
with zero raw stack bytes per hit. No `taosc-guard` executable is needed for
this step. Start a new preparation and journal rather than resuming one created
with stack measurement. A supplied `--generation` keeps its own plan, including
any explicit raw stack extent; it is never rebuilt or enlarged by these hints.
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

## Consume a frozen SYSTEM view

An explicitly admitted `frozen-view.json` selects a finite ordered SYSTEM input
supply, not a shared search epoch. Consume it independently in each arm:

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental coordinate \
  --frozen-view "$VIEW" --output "$ARM_RESULT" --mode no-llm
```

The view resolves the original init and physical concrete run read-only. The
consumer creates only private writable config and execution scratch: it does not
copy the original binary, PoC directory or traces. Planning reads the original
binary/site with that private config; generation and resident execution use the
same immutable source, including later destinations. Saved collection consumer
settings (or source config for historical runs) restore observation controls;
the consumer shell does not supply missing `BINRADAR_OBS_*` settings. Campaign
and standalone consumers use the same recorded execution policy (source defaults
for historical runs), with only explicit overrides on a fresh attempt. A later
independent evaluation retains the saved cut.
Each arm independently plans observations and builds its own action generations.
It does **not** run concrete
setup, launch a concrete producer, wait for a watermark, or acquire ownership of
the archived producer. Preflight, diagnostic K=0 admission, warming and every
lazy destination use only the selected rows. Missing evidence fails visibly;
neither resume nor standalone pool reopening follows the physical run's suffix.
A changed cut, even one selecting identical rows, requires a fresh attempt.
Named resume can omit `--frozen-view`; the journal restores its exact saved
receipt and binding. An explicitly repeated view must agree.

All offered originals are immediately eligible, including representative-only
and zero-normal selections. Closed input supply is separate from warming,
FUNCTION collection and search cutoff. The representative warms first; later
warm completions and FUNCTION results can grow within-arm epochs while the
resident continues generating. Only explicit `--system-only` or admitted K=0
fallback suppresses FUNCTION. Partial parent production and warm gaps remain
partial evidence; finite membership is not a successful producer terminal.
A fixed-qualified prefix pauses proposals only: it does not stop the FUNCTION
resident. Final warm completions and the bounded resident drain are sealed before
a paused scope can close search. If those additions invalidate a fixed candidate,
ordinary no-LLM/LLM search can resume on the updated scope while search time and
admissions remain. Once collection is drained, no further inputs are admitted,
including on resume; the final freeze admits reconciliation only. Hard search and
subject deadlines still bound this work, and an ordinary unrepaired-action
handoff still closes the current action before trying the next admitted destination.
Frozen automatic search uses the same ordered destination limits, lazy builds and
shared subject budgets as live search; it is not restricted to one destination.

Arms have independent clocks, caches, residents, journals and action decisions.
Do not use `coordinate-paired` for this mode: equal offered inputs do not imply
matched execution evidence or equal epochs. Publication keeps the exact view
reference and a small offered-input summary, never bulk inventory rows, and
remains `verified=false` until separate independent FINAL evidence exists.
Frozen candidate artifact, generation, selector-manifest, source and view paths
are relative to their owning JSON file. Embedding a candidate in a destination
or subject result rebases those references without changing the standalone files,
so the whole archive can move together. A supplied generation carrying admitted
diagnostic K=0 remains SYSTEM-only and cannot borrow a FUNCTION resident.
Subject results report `budget_scope=frozen-consumer`, offered input supply,
actual SYSTEM/FUNCTION scope and consumer timing separately from source cost.
The cutoff selects source data; it neither spends nor credits consumer time.
For the selected action, `timing.warm_clock_elapsed_seconds` spans warm startup
through collection closure. `warm_active_seconds` counts only wall time with
at least one SYSTEM worker executing, not summed worker time or later search.
An incomplete measurement across interruptions is unknown. A saved closure
restores its original counts and timings without warming again. Slot wait
includes recorded post-result feedback; missing provider measurements are
`null`, not a measured zero.

## Execution policy

Fresh runs resolve explicit options before recipe environment overrides, frozen
subject `config.env` values, and defaults, in that order. Campaign subject
configuration prefers `work/config.env`, then the subject's `config.env`.
Omitted options do not override the subject. Historical sources containing only `generate-concrete.env`
use the values present there; missing capture/layout settings are not invented.
The run-owned preparation saves requested and effective values with their origins.
Invalid selected values name the subject and field and stop preparation. Provider
credentials and arbitrary environment variables are not part of this receipt.

| Subject/recipe control | Effective setting and default |
|---|---|
| `BINRADAR_QEMU_EXEC_TIMEOUT` | `--case-timeout`, 60 seconds |
| `BINRADAR_QEMU_MEMORY_MB` | `--memory-mb`, 6144 positive MiB per execution |
| `BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP` | Concrete/DIRECTED child cap, 900 seconds; independent of mutation `--child-timeout` |
| `BINRADAR_FORKSERVER_CHILD_TIMEOUT` | Mutation `--child-timeout`, 60 seconds |
| `BINRADAR_REPLAY_CHILD_TIMEOUT` | Independent replay child timeout, 60 seconds |
| `BINRADAR_REPLAY_NO_OBSERVATION_LIMIT` | Replay no-observation limit, 64 |
| `QEMU_RAND_SEED` | Frozen guest random seed, `1`; distinct from planner perturbation |
| `E9PATCH` | Explicit rewrite tool, resolved before worker cwd changes |
| `TAOSC_LLM_OBSERVATION_TIMEOUT` | `--planner-timeout`, 1800 positive seconds, at most 3600 |
| `TAOSC_LLM_WARM_TIMEOUT` | Soft warm admission cap, 7200 seconds; zero disables only this cap |
| `TAOSC_LLM_MOUNT_NAMESPACE` | Stable guest layout, `0` or `1`, off by default |
| `BRCACHE_MAX_CAPTURE_BYTES` | Guest capture capacity, 8 MiB by default, 1–67108864 bytes |

Execution limits, layout, capture capacity and lifetime source belong to the
execution identity; planner/warm clocks and scheduling limits belong to the
journal, not a case cache key. Remaining phase and subject deadlines can shorten
an execution but never extend its configured cap. A saved receipt is not resolved
again from a changed shell on resume. The campaign also charges recipe setup
and worker startup to the subject clock; signal grace is not extra work time. A direct generation without a policy can
still be used: the new evidence pool binds the effective settings at admission.
Existing pools keep their own context; use a fresh pool for incompatible settings.
Capture/layout controls are absent from the
independent original-only environment. Init, probe, AFL and ordinary mutation
child/replay limits remain separate.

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
changes cancel the model operation and invalidate its old handles. A closure with
no new SYSTEM/FUNCTION membership does not cancel an otherwise valid model turn.
Proposal preparation resumes its frontier across short slices instead of
restarting the same prefix. Expected exhausted provider failures stay explicit
operation gaps, not worker crashes or unbounded retry loops. `--rea` selects the
resolved static-analysis executable; authenticated same-site analysis is shared
across destinations while each action keeps its own bound context. The coordinator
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
must leave cleanup inside `T_end`. With coordinator allowance `B`, default
collection and search end at `B - min(900, B/8)` and
`B - min(300, B/24)`; drain and cleanup each reserve `min(60, B/120)`.
Thus a 600-second window collects until 525 and searches until 575, with
five-second drain/cleanup limits. Explicit incompatible bounds fail rather than
silently extending the deadline. Requested limits stay fixed unless an active
resume explicitly supplies larger limits with `--extend-budget`. That amendment
is journaled without refunding admissions, work or downtime; it does not reopen a
completed result or stopped producer. A campaign's explicit larger
`--subject-timeout` with `--resume-attempt` records and forwards this amendment.
A separately supplied remaining window alone can only tighten the saved hard end.
For example, after init leaves 600 seconds of a 7,200-second request, the
coordinator uses the 600-second layout, not the original 900-second collection
offset. Paired arms divide that shortened window once; reopening a journal
never moves a saved deadline later. The coordinator can move `T_search` earlier using measured uncached case cost
and the sum of uncached SYSTEM/FUNCTION deltas for the current shortlist. The
reserve includes cleanup and is capped at `min(1800 s, 25% of T_end)` (never
shrinking a larger configured reserve). `T_collect` moves earlier as needed to
leave the configured drain before that search cutoff. The effective deadlines
are journaled, never moved later on resume, and reported in
`reconciliation_reserve`. Measurements use bounded counters, not repeated corpus
or candidate-cache scans; absent measurements retain the configured deadlines.

The soft warm-admission clock starts at first warm startup. `--warm-timeout 0`
disables only this clock, not collection or the hard subject deadline. Epochs,
actions, paired arms and resume do not restart it. At cutoff, stop new submissions
and drain admitted work within the common hard deadline; closure records
unstarted IDs, their classes and the cutoff reason. The reason is latched when
admission actually stops; successful early completion and later cleanup do not
manufacture a deadline cutoff.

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
archive checkpoints and spent budgets. Worker count, search-slice duration,
epoch-trigger policy and configuration-origin labels are scheduling metadata:
changing them does not rebind already admitted execution evidence or prevent
resume. Execution-affecting settings remain bound. Automatic destination trials also freeze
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
Named journal resume ignores ambient policy drift; explicit conflicting policy
options still fail. Campaign init is skipped on resume only when completion was
recorded. An explicit campaign overwrite stores its new policy under
`execution-policies/<digest>.json`, leaving old attempts' policy files unchanged.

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

Final publisher shutdown and remaining owned-process cleanup share one bounded
allowance, including one emergency reap window if the subject deadline has passed.
Failure of one owner does not skip the others. A timeout remains visible in
`cleanup_gaps`; it is not proof that descendants stopped. Guardians retain
descendant and writer-lock ownership until their trees are reaped. Late cleanup
cannot change the terminal journal outcome, decision or scope. Bound post-result
diagnostics may update feedback, accounting and cleanup fields in `result.json`;
ownership errors still fail the caller without masking the original failure.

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
are ceilings. Across destinations, measured second-arm time is charged to the
overall subject but not charged again against first-arm collection/search
allowances. Consumed second-arm reservation is not reserved a second time. The
hard subject deadline never moves for an arm transition. Its search, drain and
reconciliation cannot spend the remaining reserved tail.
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

QASAN SYSTEM requires a matching engine/runtime pair with the rewritten-artifact
CLI capabilities, including `--e9-original-entrypoint`. Incompatible peers fail
explicitly rather than dropping required arguments or accepting missing outcomes.
[Temporary campaigns](workflow.md#frozen-system-inputs) build the checkout
pair in Guix by default. An explicit `BINRADAR_QASAN_QEMU` selects a prebuilt
pair instead. Init, producer, warming and candidate execution share the same
immutable package. Use that same pair for a separate FINAL run. This does not
update the channel. Changed engine/runtime identities require fresh init and
producer evidence.

To run an opt-in incremental GPE campaign alongside the existing staged default,
pass `--workflow gpe` (with optional `--paired`, `--subject-timeout`,
`--cpu-cap`, `--memory-cap-bytes`, `--disk-cap-bytes`) or use the benchmark
recipes `experiment-gpe` / `experiment-gpe-paired` (and their `-tmp`/`-tmp-bug`
variants).

Campaigns take `WORKDIR [GPEDIR]` and **stop at synthesis**. The full
`--subject-timeout` (default 7,200 seconds) is available to the subject, with
no independent evaluation stage or reserved verification window. It is a cap,
not a minimum runtime. Init, admission, preparation, queueing after admission,
search, final candidate rechecks and cleanup all use the same deadline. Each
coordinator receives the full requested limit and the remaining time; watchdog
signal grace stays inside the limit. Arms and destinations do not reset the
clock. Search can finish early. The output is a candidate, not proof of repair.

CPU init, preparation, no-LLM and paired synthesis use `--jobs`; only independent
LLM stages use `--llm-jobs`. Actual provider calls retain `--llm-slots` gating,
including paired mode. A later preparation timeout or partial closure does not
withdraw an already committed candidate.

For a fresh campaign without model calls, add `--no-llm`:

```sh
# From benchmarks/, benchmarks/loftix/ or benchmarks/arvo/; use a fresh workdir.
TAOSC_LLM_MOUNT_NAMESPACE=1 just experiment-gpe-tmp workdir-gpe-no-llm \
  --jobs 64 --no-llm
```

This keeps `taosc-init` and full no-LLM search (fixed guards plus enumeration).
The `gpe-llm` stage is skipped;
`--llm-jobs` and `--llm-slots` do not limit admission. Unlike `--fixed-only`, it
does not restrict search to fixed guards. Unlike `--from-stage gpe-no-llm`, it
does not skip initialization. The option requires `--workflow gpe` and cannot be
combined with paired mode or an LLM entry stage. A named resume preserves the
saved arm selection without repeating the option; `--no-llm` rejects resuming
an attempt that includes an LLM arm instead of silently changing its contract.

`--shared-original` shares one preparation across independent consumers;
`--prepare-only` saves it without synthesis. Readiness lets consumers join the
live stream, but preparation succeeds only after the owner closes it cleanly.
If the owner fails, inspect the retained prefix and the separate preparation
failure. Use `--reuse-attempt ID` to consume the preparation in a **fresh**
independent or paired attempt, even if the previous mode was different. Reuse
requires `gpe-shared-preparation-v2`; incompatible preparation is rejected before
a new attempt is created. A new synthesis attempt starts a new warm clock.
Prepared consumers and standalone verification use the
saved workdir, original stream, plan and execution policy; they do not require
the old init directory, rerun setup or resolve policy from the current shell.
An explicit policy receipt must agree on execution semantics (case timeout,
memory, namespace layout, capture capacity and lifetime source). Fresh consumers
may change planner, warm and original-child scheduling limits without rebuilding
compatible evidence; only explicitly overridden fields change receipt provenance.
Named resume still keeps its saved policy. Use
`--mount-namespace` or `--no-mount-namespace` to override the layout explicitly.
Shared originals alone do not establish matched evidence. Live owner loss and
partial preparation or cleanup remain coverage gaps, even if discovered after
consumer startup. Clean terminal completion is not owner loss; a resumed ready
owner refreshes its identity before waiting for the original stream.

Generation admission rejects an expired deadline before creating build output.
Timed-out builders receive only a bounded cleanup/reap grace, not more execution
time, and their retained attempts can be retried privately once inactive. These
timeouts are partial destination trials rather than infrastructure failures.
A failed build may be retried in fresh output after its writer is known to have
stopped. Direct `warm` uses the generation's saved case timeout and memory limit
when those options are omitted.

Shared preparation owners remain admitted subjects bounded by `--jobs` until
reaped. They do not take an additional foreground slot, so `--jobs 1` can still
run a ready consumer. Campaign locks release when the subject settles.

For fresh single-arm synthesis use `--from-stage gpe-no-llm` or `gpe-llm`,
optionally with `--reuse-attempt ID`; the skipped sibling's publication is not
imported. `--resume-attempt ID` continues the same attempt, preserving committed
arms, elapsed work and downtime. Resuming an unfinished older synthesis attempt
releases its former evaluation reservation within the original subject limit.
Completed attempts stay closed. Historical verification-only attempts cannot be
resumed as synthesis. See [campaign comparison](campaign-comparison.md) for the
budget and evidence distinctions.

### Evaluate a saved attempt

From the subject directory, explicitly name the receipt and a fresh output:

```sh
just gpe-verify workdir-gpe-no-llm \
  "workdir-gpe-no-llm-gpe/attempts/$RUN_ID/attempt.json" \
  "evaluation-$RUN_ID" --timeout 1800
```

This is a separate command with a fresh timeout (default 1,800 seconds shared
across eligible arms), not the time remaining from synthesis. It leaves the
synthesis results and campaign status unchanged. Inspect the new `summary.json`
and each evaluated arm's `gpe-final.json`. Missing publications stay unavailable.
A shared preparation uses its saved workdir; a frozen receipt identifies its
source and cut. The verifier preserves SYSTEM-only scope for an admitted K=0
fallback. Use repeatable `--held-out-input FILE` or, for a timed frozen view,
`--verify-frozen-tail` here, not on the synthesis campaign.

Remove the old verification output positional argument and `--no-gpe-verify`
from campaign commands. The campaign no longer accepts `--gpe-verify`,
`--gpe-final-cap`, `--from-stage gpe-verify` or `--source-attempt`. To check
one publication directly, use `binradar-verify-gpe` as shown above.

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
