# Incremental GPE evidence and sealed epochs

This opt-in interface consumes an existing [GPE generation](gpe.md#build-a-native-generation)
and [committed original cases](observations.md#plan-from-a-live-concrete-run).
It warms new cases, stores evidence, seals comparison populations and evaluates
an explicit GPE statement against one population. For fixed-first search and
candidate publication, use the separate [GPE synthesis commands](gpe-synthesis.md).
Neither interface launches producers or runs FINAL.
The ordinary schema-3 [synthesis workflow](synthesis.md) is unchanged.

Use a development checkout with matching BinRadar and `utils/taosc-llm` sources.
These interfaces are not a claim of package/channel publication. Run commands
from the repository root with `uv run --project utils/taosc-llm python -m
taosc_llm.incremental`. Keep generation and producer input trees immutable;
choose a separate pool and a private candidate-cache directory.

Guest execution fixes `LC_ALL=C.UTF-8`, regardless of an inherited ASCII locale.
Current GPE evidence uses `gpe-evidence-v2` contexts to separate these executions
from earlier ASCII-policy outcomes. Existing generation artifacts remain usable,
but start fresh evidence pools and search journals rather than resuming a
pre-cutover context. Historical records keep their original outcomes and identity;
they are not migrated or reclassified by the locale change.

## What is fixed?

| Unit | Bound identity | What may grow |
|---|---|---|
| Generation | Original run, artifact, plan, action, providers, execution policy and explicit semantic versions | Evidence cases |
| Case | Input digest or resident/snapshot/mutation identity, invocation and oracle | Append-only neutral observation revisions |
| Epoch | Ordered SYSTEM/FUNCTION IDs, exact observation revisions, watermark, residents, oracles, exclusions and policy digest | Nothing |
| Case execution cache | Generation/context, case, oracle, descriptor bytes, iteration, capture requirement and evaluator version | Results for new cases/candidates |
| Report cache | Case context plus exact epoch/scope/policy, capture requirement and host/offline mode | Reports for new epochs |

A local candidate ID is not a cache key. New inputs do not rebuild the artifact
or invalidate already evaluated cases. Native executions and resident replies
are independent of the epoch. A result inferred from a neutral recording also
requires the exact pinned observation ID, which includes the recording fingerprint.
Replacing the pool cannot make an old neutral reference stand for new evidence.
Equivalent timeouts such as `120` and `120.0` identify the same execution limit.
New actions or changed plans require a new generation. An epoch can be evaluated while the pool receives more evidence;
late arrivals and late worker completions cannot enter its membership.

## Warm an initial backlog or follow a live producer

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental warm \
  --generation "$GENERATION" --concrete-run "$RUN" --pool "$POOL" \
  --workers 4 --case-timeout 60 --normal-exit 0 --seal
```

Without `--follow`, this drains one available prefix without waiting for producer
closure. `--follow --budget 120` also polls for new commits while workers run.
Worker completion releases a slot immediately, independently of producer polling.
If the budget expires even during input admission or a queue claim, remaining
unsubmitted cases become `unstarted-at-cutoff`. Submitted executions drain under
their finite per-case timeout; the standalone warm budget is not a hard
child-kill deadline. A Python `WarmRunner` can additionally receive an absolute
`execution_deadline`; the subject coordinator uses it to bound native waits and
join cleanup inside the subject limit without changing case identity.
`--seal` prints the resulting epoch ID.

The representative is submitted and completed before ordinary cases. Explicit
Python `priority_ids` counterexamples go next; remaining normal controls and
targets alternate, starting with a normal when available. A target backlog cannot
starve controls, including with one worker. At most `--workers` executions are in
flight. Inputs arriving while other workers run are admitted by the next poll.
There is no normal-count, completed-collection or resident-ready barrier. A worker
failure affects its case, not other cases.
Proven producer identity or committed-prefix drift invalidates dependent pool
evaluation. A wrong source argument or transient I/O error instead stops the
operation without poisoning the pool. Correct the path or storage problem and
resume from the last committed cursor.

The committed reader consumes only new log intervals and hashes newly admitted
inputs. Resume restores its saved prefix once, without rehashing unchanged input
payloads. Strict completed legacy runs can supply an initial backlog; interrupted
legacy runs are not made valid by this interface. Idle polls do not rewrite
unchanged cursors or rescan captures.

States are `pending`, `started`, `usable`, `truncated`, `unavailable` and
`unstarted-at-cutoff`. Original observations and labels are immutable. Neutral
outcomes, completeness and reasons are separate fields. A new `warm` invocation
recovers interrupted/cutoff work; it does not silently retry completed gaps.
`--overwrite` explicitly replaces an inactive pool. The CLI checks the current
concrete run, generation and previously recorded inputs before removing anything,
even on first use. It cannot take ownership from an active writer. Python callers
should supply `EvidencePool(..., concrete_run=run, overwrite=True)` so the current
source is protected before the first admission.

### SYSTEM oracle limits

Fresh generations bind a QASAN SYSTEM backend when the concrete producer records
`execution.oracle=qasan-main-v2`, regardless of weakness, or when lifetime inputs
or a frozen `CWE-416`/`CWE-805` weakness request it. Producer engine/runtime hashes
without that oracle marker alone do not turn a native source into QASAN evidence.
Neutral warming and divergent candidate execution use the
same recorded QASAN engine/runtime identities and exact `.brgpatched` artifact.
A target becomes usable only when neutral execution reproduces its original
canonical fault PC, with complete authenticated BRGC/branch evidence and a site
hit (`exact-qasan-fault`). Native normal exit is never a substitute. A different
fault, site miss, timeout, missing peer or incomplete evidence remains a case-local
gap; another exact target can still start synthesis. Candidate outcomes distinguish
QASAN normal completion, the original target and other crashes. Normal completion
is not functional-preservation proof.

Fixed-first SYSTEM trials, including early destination sampling, may omit a new
scalar/stack capture for a nonneutral QASAN candidate. They still require the
actual selected descriptor's independent branch log, exact outcome, matching hit
count and complete channels. Observed traps remain vetoes even when the outcome
is missing; zero hits never demonstrate a fired repair. Neutral warming and the
sample's neutral alignment retain full authenticated BRGC evidence. Nonfixed
proposals, FUNCTION replay and historical native execution keep their existing
capture requirements. Decision-only recordings cannot predict another predicate
or supply full-vector reuse, and their outcome/report/unfinished-assessment cache
identities cannot satisfy a full-capture request. This avoids unnecessary capture
work, not provider queries needed to evaluate the guard or independent FINAL.

A completed exact direct SYSTEM execution can retain its own independently
witnessed branch vector and outcome when BRGC stops at its byte or 65,536-hit cap.
The captured prefix must remain well formed and agree with that vector and actual
descriptor; runtime or malformed-channel failures remain gaps and actual traps
remain vetoes. This is exact-execution evidence only: a truncated scalar capture
cannot predict another descriptor, supply full-vector reuse or become a reusable
neutral observation. The case cache keeps the exact outcome and compact branch
activity, without compressing or storing that unusable scalar BLOB. Neutral warming
and FUNCTION replay retain their full-capture admission requirements.

Native-origin generations without a QASAN request, and historical generations
without a saved QASAN binding, retain the [native evaluator](gpe.md#native-case-evaluation).
`--normal-exit` sets their exact native exit oracle; it does not constrain QASAN's
normal-completion classification. Native/QASAN matching crash categories still
provide only `crash-outcome-only` alignment, **not exact fault equivalence**.
Rebuild historical generations into a fresh directory to enable QASAN SYSTEM
evidence; saved generations, labels and caches are not relabelled.
FUNCTION cases retain their separately bound native resident oracle. A generation
using the QASAN lifetime source enables compatible shadow checking in that tracer
and pins the same guest library, while its native binary and policy remain part
of the resident execution identity. Attempt 1 must establish its own typed fault;
a concrete QASAN target or a saved capture cannot provide that missing reference.
Other original faults remain diagnostic exclusions, never new target labels. A usable
neutral target can fail the candidate oracle: this is evidence, not a failed
warm operation. None of these outcomes replaces independent FINAL.

## Frozen SYSTEM input supply

A [frozen campaign](workflow.md#frozen-system-inputs) supplies one authenticated,
ordered finite inventory to each independent arm. Its view binding includes the
parent execution, requested cut, exact selected log boundary and input digest.
The physical producer remains available for probe and FUNCTION entrypoint
metadata; it is not a fake closed stream. A saved live-reader cursor must not
substitute for a frozen view because a live reader may admit newer rows.

Frozen admission uses only selected originals, including the representative's
unchanged fault label. Original IDs and manifest order remain separate obligations,
even when payloads share an execution/cache identity; exactly the authenticated
original ID is representative. It closes input **supply**, independently of parent success
and independently of pending/started warming, FUNCTION generation or search.
The entire finite offered inventory is admitted even at an already expired warm
cutoff; native executions do not start, and those cases remain `unstarted-at-cutoff`.
Admission then stops producer polling rather than repeatedly validating idle inputs.
Representative-first warming, normal priority, local epochs and case gaps retain
their ordinary meanings. A later-cut plan or a different view cannot reopen a
pool, journal or publication from an earlier cut. Destination changes retain the
same offered inputs while creating their own generation and evidence pool.

Inventory and input versions are reused on resume. Unchanged payloads are not
rehash-audited at idle ticks or candidate lookups; changed versions must match
their pinned digest before use. A missing selected input is an evidence error,
not permission to shrink the scope. The excluded suffix is neither a planning
sample nor a fallback source. Only explicitly requested post-publication temporal
verification may access its payloads.

Frozen pool replacement protects both the view receipt and its selected inventory
before deleting output. Frozen standalone selection and guard-wide stop keys bind
the exact cut, including distinct cuts that select identical payloads. Moving a
view reference between action directories does not reset a guard stop when the
observation recipes and hooks agree. Runtime binding still authenticates the
exact saved plan. Frozen publication references are relative to their owning
JSON file; embedding them
rebases paths without rewriting the standalone candidate or its activation files.

Final verification checks **all offered** SYSTEM rows, not just warmed successes,
and records fresh FUNCTION verification separately. Parent failure/interruption,
unstarted cases and unavailable observations retain their gaps. Equal offered
input digests do not mean equal epochs, usable evidence or scores across arms.

## Add committed FUNCTION evidence

Use the matching [GPE resident](gpe.md#opt-in-resident-command), after its existing
ready boundary:

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental import-functions \
  --generation "$GENERATION" --concrete-run "$RUN" --pool "$POOL" \
  --resident-run "$RESIDENT" --socket "$RESIDENT/replay.sock"
```

Import joins retained IDs with committed `binradar.br` observations, the actual
neutral BRGC stream and its mutation sidecar. Attempt 1 supplies the typed native
fault reference. Generation, resident, execution/model, selector and iteration
bindings must agree. Files alone are not commits. Missing, truncated or mismatched
case evidence stays an explicit gap; orphan pairs cannot add cases. Repeating a
completed import checks the live READY identity and inventory and the committed
file version, without rereading unchanged frames or all previous pool cases.
An interrupted join does not count as a completed import. The Python importer
also accepts an absolute monotonic `deadline`; expiry retains earlier committed
batches without a completed-import receipt.

The subject coordinator additionally joins authenticated live resident prefixes,
without waiting for READY or the closure-only `gpe-run.json`. Its durable cursor
binds the resident/execution/model, native baseline, log identity and committed
byte offset. Cursor and case updates commit together. A later prefix reads only
new frames through its last retained ID; sparse attempt numbers and unretained
attempts do not become extra obligations. Closing metadata, when present, must
agree with the same identity. The standalone command above keeps its closed-run
contract. The coordinator advances at most 128 frames/cases per tick, with an
elapsed budget checked between cases and no open SQLite transaction while idle.
It accounts for the remaining retained inventory in its closing scope. Only retained IDs
become FUNCTION obligations. `discarded_unretained` counts committed attempts
outside the retained inventory without adding them to every epoch or report.
A retained ID missing its commit or capture still produces a case-level gap.

Mutation IDs are namespaced by their owning resident. A new parent cannot inherit
an old case ID merely because it retains the same mutation number. No parent is
started or discovered automatically. Already authenticated equal-vector evidence
and exact cached candidate outcomes can remain usable after shutdown; a new
divergent FUNCTION evaluation needs that same live parent. No BRGC file restores
a process snapshot.

## Seal a population

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental seal \
  --generation "$GENERATION" --concrete-run "$RUN" --pool "$POOL"
```

The returned object lists exact SYSTEM/FUNCTION IDs and observation revisions,
not just a high watermark. Pending and unusable obligations appear in exclusions
with their reasons. Previously admitted cases retain their sealed usable revision.
A later diagnostic gap remains in the pool, not a second count in exclusions.
A named `--parent-epoch` does not drop obligations from a later sealed scope.
With no scope change, sealing returns the latest epoch. Repeating an earlier
parent/scope pair returns its existing epoch without advancing the latest seal.

`--policy FILE` binds a JSON policy object into the comparison scope. Stage D
reports use the per-case C oracle; policy metadata is not a plug-in ranking or
repair-acceptance algorithm. Different policy scopes get different reports while
reusing unchanged case executions. The subject coordinator's timing and minimum
target prerequisites are separate; sealing an empty pool does not create a
successful evaluation.

## Evaluate only the delta

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental evaluate \
  --generation "$GENERATION" --concrete-run "$RUN" --pool "$POOL" \
  --epoch "$EPOCH" --cache "$CANDIDATE_CACHE" \
  --statement 'if (rax == 0) goto error_handling;'
```

`--offline` forbids execution and resident access; it can use authenticated stored
observations. `--cold` bypasses existing outcome/report cache reads for a bounded
comparison, while retaining new observations. SYSTEM divergence executes the same
admitted artifact privately. FUNCTION misses are submitted in bounded batches
against their pinned parent. Complete-vector reuse and first-divergence/trap rules
remain those of [GPE capture/replay](gpe.md#capture-and-replay).

For an incumbent evaluated on 100 cases, an epoch adding 200 requires only those
200 new case evaluations. A fresh descriptor must account for all 300. Reports
are recomputed for the new scope; an old aggregate is never compared as if it
covered the expanded population. Runtime provenance can differ in a cold run,
so compare outcomes/rejections over identical ordered IDs, not execution counts
or capture fingerprints.

The Python `EpochEvaluator(..., workers=4, execution_deadline=...)` evaluates
SYSTEM misses with bounded independent worker evaluators and scratch directories.
Only the owner writes SQLite; report rows retain sealed membership order regardless
of completion order. `execution_deadline` can be an absolute monotonic value or a
callable returning the current operation deadline. Refresh it for every slice or
reconciliation; native execution, cold evaluation and existing FUNCTION connections
all resolve the callable rather than retaining an earlier deadline. Cancellation
joins owned workers and native cleanup before returning.

An authenticated complete-guard trap stops further execution for that descriptor.
Python fixed trials additionally use `stop_on_fixed_rejection=True` to stop after
an observed normal activation or a complete nonempty all-zero required target,
even without its outcome. Already submitted work is joined. Every unexecuted case
remains an explicit unavailable row; early stopping never shrinks the scope or
turns missing evidence into success. The generation-wide trap veto remains durable.

The command returns `report` and separate cache-work counters. Report schema 2
keeps original labels, compact neutral summaries, case outcomes/reasons, exclusions,
denominators and actual representative identities. Each row includes `case_id` and
`evidence_id`: use `pool.case(case_id, evidence_id)` for the exact producer row,
FUNCTION groups and sidecar, or `pool.load_recording(evidence_id)` for the capture
and branch vector. Keep the pool with reports that reference it. Older reports
are not returned as schema 2; stored trap vetoes remain in effect.

`pass` means agreement with the chosen
oracles on this scope only. Empty scopes are unavailable; exclusions and unknown
cases remain visible as partial coverage. No result sets `verified=true`.
Authenticated trap rejection is sticky for that descriptor/generation, including
when an older report is revisited. Transient unavailable executions are retried
as deltas, not cached as passing outcomes or allowed to shrink the scope.
The coordinator additionally checkpoints one unfinished host assessment's ordered
cursor and temporary gap rows at suspension or bounded gap batches. Successful
case results already live in the execution cache; ordinary cache hits do not
write and delete a second assessment corpus or hash each result again. A FUNCTION
batch containing gaps commits those checkpoints in batches, not once per case.
Resuming that assessment skips cases already attempted, including timeouts, so
one slow case cannot starve the remaining scope.
These rows are not reusable execution-cache outcomes: a later independent
assessment retries transient gaps, and a changed epoch cannot reuse the old
assessment cursor.

## Ownership, persistence and audit

`pool.sqlite3` holds indexed case metadata, immutable observation revisions and
epochs. `evaluation.sqlite3` in the candidate cache separates execution results,
deduplicated actual recordings, trap witnesses and reports. Reused neutral
recordings reference the pool instead of copying their payload per candidate.
A bounded in-process cache shares authenticated neutral evidence across different
descriptors. When neutral comparison diverges, an indexed same-case lookup can
also reuse a saved nonneutral recording, including after reopening the cache.
It requires the same generation, case and oracle, authenticated full ordered
vector equality and a complete outcome. Comparison stops at the first divergence;
later recorded states cannot establish a trap or repair. Decision-only recordings
are not reusable vectors. Cold comparisons bypass these actual-recording hits;
evictions and oversize records may require another neutral read.
Large compressible BRGC recordings use zlib in both databases; identities
remain over the raw bytes. Existing raw recordings are still readable. Use
matching readers for newly written databases.
SQLite WAL with normal synchronization batches case and activity writes; there
is no per-case explicit `fsync` or full-corpus audit. Reader handles can coexist
with the pool's writer. One writer owns each pool/cache; matched search arms
should use the same sealed pool and private candidate caches.

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental inspect \
  --generation "$GENERATION" --concrete-run "$RUN" --pool "$POOL" --epoch "$EPOCH"
uv run --project utils/taosc-llm python -m taosc_llm.incremental verify \
  --generation "$GENERATION" --concrete-run "$RUN" --pool "$POOL"
```

`verify` explicitly audits stored evidence and exits 1 when that audit reports
errors. Normal load, seal and cache lookup do not repeatedly hash owned capture
payloads. Compatibility keys use explicit
format/semantic versions and native identities, never Python source hashes.
The pool and SQLite transaction are trusted local storage, not a sandbox or a
continuous tamper detector. Keep copied/live data with its original format; BRCH
and GPH are not imported as BRGC.

The Python interfaces live in `taosc_llm.incremental.store.EvidencePool`,
`warm.WarmRunner`, `warm.import_functions` and `evaluation.EpochEvaluator`.
`taosc_llm.warm.bind_epoch` binds an existing consumer handle to a scope digest;
it does not relax `bind_population` for ordinary prepared datasets. A host
coordinator can call `pump()`, `seal()` and `evaluate()` between producer events.
The opt-in [subject coordinator](coordinator.md) owns concurrent producers,
concrete-first search, deadline closure and cumulative resume budgets. Native
resident interleaving, campaign default changes, held-out checks and independent
FINAL remain separate work.
