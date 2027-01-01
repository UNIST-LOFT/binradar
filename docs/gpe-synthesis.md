# GPE synthesis over sealed evidence

This opt-in source-checkout workflow evaluates fixed, manual, no-LLM and LLM
proposals with one [GPE/1](gpe.md) compiler, artifact, evaluator and publisher.
A fixed template is a candidate origin, not a separate executable family.
The ordinary schema-3 [synthesis commands](synthesis.md) remain unchanged.

Prepare a native generation, warm its [evidence pool](incremental-evidence.md),
and seal an epoch first. Search does not launch producers, discover a site,
build another action, create a resident or run independent FINAL. A new
input extends evidence; a changed action or plan requires another generation.
Use matching BinRadar and `utils/taosc-llm` development sources, not an assumed
released package combination.

## One frozen action

Run from the checkout root. All statements use **failure polarity**: true takes
`error_handling`, false preserves the original instruction, and 2 is a trap.

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental synthesize \
  --generation "$GENERATION" --concrete-run "$RUN" --pool "$POOL" \
  --epoch "$EPOCH" --output "$RESULT" --cache "$CACHE" \
  --mode manual --statement 'if (rax == 0) goto error_handling;'

uv run --project utils/taosc-llm python -m taosc_llm.incremental synthesize \
  --generation "$GENERATION" --concrete-run "$RUN" --pool "$POOL" \
  --epoch "$EPOCH" --output "$RESULT" --cache "$CACHE" \
  --mode no-llm --weakness CWE-369
```

Manual mode evaluates the explicit hypothesis; it does not spend work on other
pending proposals. Automated modes try applicable fixed templates first, then
continue synthesis if they fail. `--fixed-only` stops after those templates,
without beam search, provider calls or session review. It is a diagnostic
comparison route, not an independent FINAL verdict. Even a prior nonfixed incumbent at the observed
optimum does not bypass an applicable fixed trial. `--weakness` overrides the
recognized init weakness saved by newer builders. Neither hint grants capabilities;
if both are absent no fixed template is assumed. Automated
search requires a usable neutral target, but not normals, FUNCTION cases,
collection closure or a ready resident. Explicit manual evaluation can inspect
a normal-only scope without claiming target repair.

Templates include assertion (`CWE-617`), decoded zero divisor (`CWE-369`),
tracked freed storage (`CWE-416`), allocation bounds (`CWE-805`) and mapping
permissions (`CWE-823`). Missing capabilities remove dependent templates only.
Proved UAF wrappers use their complete ordered approved ranges, never a call
pointer's memory operand; partial approved coverage offers no wrapper template.
CWE-416 fixed templates accept either requested-byte main-image PLT lifetime
tracking or explicitly built QASAN lifetime provider 3. The latter remains
eligible with no bounds provider, PLT bounds or trace-ring bounds/projection;
the ring itself supplies no lifetime history. Missing spatial routes remove
only their dependent spatial/projection proposals, not available shadow queries.
Requested-byte PLT lifetime coverage is not QASAN UAF provider parity. The QASAN
source evaluates only engine freed poison (`0xfd`), using the same bound source
for neutral capture and candidate execution. It requires the matching active
engine and preloaded `libqasan.so`, not standalone execution. Missing query
support remains unavailable; unknown lifetime providers and scalar guards are
not authority to invent lifetime facts. Automatic CWE-416 preparation and direct
`--lifetime` retain the standalone-capable PLT default. Neither provider establishes
corpus repair or stale-pointer detection after an address has been reused.

## Ordered destination trials

Build and warm each host-approved action generation separately. Supply an
ordered JSON array to `select`; paths resolve relative to this JSON file:

```json
[
  {"generation":"generation-a", "concrete_run":"concrete", "pool":"pool-a", "epoch":"epoch:<sealed-a>"},
  {"generation":"generation-b", "concrete_run":"concrete", "pool":"pool-b", "epoch":"epoch:<sealed-b>"}
]
```

```sh
uv run --project utils/taosc-llm python -m taosc_llm.incremental select \
  --trials trials.json --output "$RESULT" --weakness CWE-369 --mode no-llm
```

The inputs must share the original run and instruction. Each trial retains its
own artifact, warm evidence and cache; outcomes never transfer across actions.
A guard-wide stop applies only to the same ordered descriptor and unchanged
pre-action plan/provider/execution contract.

| Fixed observation | Remaining action trials |
|---|---|
| Authenticated normal activation, including before an outcome gap | Stop this guard; other guards remain eligible |
| Required target with a complete, nonempty all-zero vector | Stop this guard, even if the outcome channel is missing |
| Fired target followed by a crash | Try the next action |
| Timeout, missing activity or failed trial | Keep the gap; continue remaining trials and synthesis |

A qualified fixed trial needs an observed fired target-to-normal transition and
no observed required-case rejection. Normal controls must remain normal without
firing. Gaps remain explicit, not passes; zero normal controls gives no normal
preservation claim. New normals can revoke earlier fixed qualification.

A nonempty complete all-zero target is a fixed rejection even if another target
was repaired and the missed target's outcome is missing. Zero hits or a missing
vector do not prove this. A failed fixed evaluation leaves a trial gap, not a
pending proposal that must succeed before synthesis can continue.

Missing generations, unusable epochs and actions without a neutral target are
reported by input `trial_index` and skipped. Mixed original runs or instructions
are still rejected. If no usable action remains, the result is `no_candidate`.
If no fixed trial qualifies, an action that repaired some targets but failed on
others is preferred to one with no repairs, provided no normal activation,
other crash, control rejection or trap disqualifies that preference. This chooses
an action for synthesis, **not** the failed fixed guard. Ties use upstream order;
the remaining fallback avoids observed new crashes where possible. The selected
action continues through the same synthesis path. `selection.json`
records the trials and exact child publication; it does not report skipped
trials as executions or absent evidence as repair.

## Search, epochs and ranking

No-LLM search constructs typed atoms from declared operands, observations,
registers and provider facts. Equality, observed inequalities, scalar relations,
projection, guarded nullable observations, sign tests and arithmetic receive
interleaved budget turns; a large raw stack cannot exhaust the budget with one
family. Arithmetic includes `+`, `-`, `%`, supported overflow predicates and
`&`, `|`, `^`, `<<`, `>>`. Nullable arithmetic reads follow validity guards;
variable remainder excludes trapping divisors. No proposal introduces a new
memory read. In coordinator-built generations, stack fields are
[ordinary observation slots](observations.md#stack-values-in-gpe). Narrow unsigned
slots use their recorded sign-extension width, for example `sext(obs[0], 16)`.
Only an explicitly built raw window enables additional `stack()` sources.

Admitted scalar recipes supply status-guarded count-versus-capacity hypotheses
at scales 1, 2, 4 and 8. Signed counts must be nonnegative before conversion to
unsigned sizes. Direct RSP scalars and remaining-byte bounds have priority;
diagonal traversal gives distinct counts and bounds turns before aliases.
Division avoids multiplication overflow. Total object size remains weaker than
remaining capacity at an interior pointer. Projection alternatives use the
bound's actual zero-hop register pointer and test nonempty overflow first;
they describe the ordered projection, not the full live table. Four ordinary
atoms alternate with four scaled atoms under the shared atom cap. There is no
separate four-pair/32-scaled-atom cutoff. No trace or fault-width input is supplied
to synthesis. Identical available inputs cannot separate a normal from a target.

At most 64 sampled hits interleave labels and cases, prioritizing the
representative and counterexamples, with up to 32 active case streams per label.
Exhausted batches refill; distinct-state primary hits vary deterministically by
case, and priority cases receive two early state opportunities. Distinct-state
discovery scans repeated hit prefixes, retaining late changes as well as bounded
stratified fallback positions; it does not stop at a case's first two hits.
Cutpoints consider all retained hits, not just the first eight. Discovery positions
are reused within the frozen epoch. Address-like constants and derived thresholds
are excluded, while state relations, NULL and ordinary scalar boundaries remain.
Projection tests include the actual memory access width. Predictions prioritize
target activation opportunities before normal branch regressions, subject to trap
admission; they never claim an executed recovery outcome. Every atom remains a
composition component, including nonvacuous and trap-prone alternatives. Ordered
Boolean composition preserves short-circuit truth/trap semantics, and quantifiers
evaluate the whole body on one slot in native order, including empty slots.
New epochs and newly retained same-epoch counterexamples refresh the prediction
frontier without forgetting settled admissions.

`archive.sqlite3` retains host-approved origins, compressed host assessments,
the incumbent, bounded diverse shortlist, host counterexamples, pending work and
spent budgets. `Archive.reports()` lists host assessments, not every exploratory
model check. Confirmed traps remain vetoes regardless of origin. Shortlisting
prioritizes the active scope, then the most recent historical work. At an explicit epoch advance,
recheck the incumbent/shortlist before proposing new work. Existing candidates
use D's case-cache delta; new contenders account for the whole sealed scope.
Late warm completion cannot enter a running comparison. No candidate-specific
failure removes an obligation.

Fixed and no-LLM traversal retain their live iterator/frontier across host slices
and remember settled proposals by epoch and search settings. Preparation pauses
preserve fetched samples, partial atom masks and composition progress; the next
slice resumes instead of restarting the same expensive prefix. A completed partial
assessment is settled work, not a reason to retry its timeout on every slice.
Process resume rebuilds traversal once and skips settled IDs without fresh
admissions. The `gpe-beam-atoms-v4` scheduling identity reopens older exhausted
frontiers while retaining evaluation and elapsed-time spending. New epochs or an
explicit independent recheck can retry transient gaps. Only admitted evaluations
are pending work; completed rechecks remove exactly their matching pending entry.
Closing reconciliation can reuse a completed same-scope partial host assessment
without another admission, including at a budget cap. It cannot discard a newer
admitted recheck, and all trap/fixed vetoes still apply; gaps remain partial coverage.

All ranking compares one epoch: fewer designated target outcomes on shared known
case IDs, then fewer branch regressions on shared comparable normal controls;
ties retain the incumbent. For the same descriptor, a host retry that resolves
an unknown without losing known observations replaces the partial report, even
when it reveals a failure. Contenders are compared again against the updated
incumbent. Different crashes and unknowns stay separate by domain. Losing
observations is not improvement. Fixed qualification is stricter
than this rejection-only ranking. A fixed failure does not forbid the same
expression from explicit manual or synthesis evaluation. A new eligible host
origin with equal support can replace an ineligible fixed report without claiming
an improvement in outcomes. A confirmed semantic trap forbids publication for
every origin and epoch of that generation.

**SYSTEM has a deliberately limited oracle:** original QASAN labels are preserved,
while the native neutral signal signature supplies the native rejection metric.
Equal signals do not prove equal QASAN faults. A normal result means process
termination without a signal, not necessarily exit status zero or functional
correctness. This differs from the evidence command's exact-exit oracle agreement.
FUNCTION outcomes retain the resident's typed attempt-1 fault reference. Reports
carry `oracle_basis`; neither domain's score establishes repair or FINAL.

Default search admission limits are 512 cumulative host reports and 10,800 seconds;
no-LLM uses at most 1,024 atoms and beam width 12. Override with
`--max-evaluations`, `--timeout`, `--max-atoms` and `--beam-width`. Actual case
executions and cache hits are different from report admissions. Reopening a
compatible output resumes spent budgets and pending work; increasing a limit
can admit more work but never resets what was spent. `select` shares its allowance
across actions. Limits stop new admissions, not an already admitted case; its
finite execution watchdog still applies. `observed-epoch-optimum` pauses new
proposals once the admitted cases meet the objective. Pending warm work or
excluded diagnostics do not consume the remaining proposal budget. Exclusions
still mean partial coverage; unknown admitted outcomes or activity cannot establish
an optimum. A later epoch rechecks the candidate against newly admitted cases.

Use `--overwrite` to reset owned search/publication records explicitly. Active
writers and admitted input trees are protected; unrelated files and reusable
candidate caches are not deleted. Use separate private caches for matched arms.

## Model proposals

Add `--mode llm --provider-env PROVIDER.env --rounds 4`. Pi SDK 1.4.0 and the
existing provider configuration are required only when fixed trials do not
already qualify. Each operation has a fresh epoch-local context; the default
round count is four, with a 1–16 range and a 3,600-second per-operation ceiling
inside the cumulative search budget. Explicit abstention is reported as
`abstained`; expiry is `model-operation-deadline`, not evidence that the model
completed its search. The coordinator exposes `--llm-operation-timeout` separately
from its non-LLM search slice and may retry expired operations within the same
cumulative subject budget.

Only these GPE tools are exposed:

| Tool | Authority |
|---|---|
| `get_gpe_context` | Frozen plan including selected stack offsets, widths and signs, grammar, counts, incumbent and bounded same-epoch host feedback |
| `get_gpe_analysis` | Bounded frozen procedure views; absent/failed static analysis stays explicit |
| `list_gpe_cases` | Up to 64 scoped cases per query-bound page |
| `get_gpe_case` | Neutral evidence: three hits, or 16 exact projection slots per detail page; 256-byte stack pages only for a nonempty raw window |
| `evaluate_gpe` | Offline canonical evaluation; no target execution or resident access |
| `get_gpe_result` | Issued result feedback, without rerunning evaluation |

`get_gpe_analysis` supports `function`, `instructions`, `references` and
`decompilation` views. Function view defaults to a facet inventory; facets include
`cfg`, `callers`, `callees`, `strings`, `references`, `native_api` and `value_flow`.
Only function view accepts a facet or top-level address; an address requires a
facet other than `native_api`. Instruction windows use an exact frozen instruction
address and `before`/`after` decoded-instruction counts (default 20, range 0–100),
confined to one saved body range. References require `site=patch|destination`
belonging to the procedure. Pages retain the 120-record/8,192-byte limits and a
32,768-byte final envelope ceiling. Query-bound cursors expire with the context.

`get_gpe_case` accepts an existing captured `hit_index` (integer 0–2,147,483,647)
or `tail=true` for the final at-most-three neutral hits. Tail excludes
`hit_index` and `state_id`; `tail=false` may accompany either. Case cursors bind
these selectors. Detail pages expose at most 256 raw stack bytes or 16 exact
projection pairs, never both. Stack offsets range from 0–1,048,575 and projection
indices from 0–255; stack detail requires a nonempty declared raw window.

Offline result rows and summaries separate actual known/unknown activity and
comparable regression denominators from predicted target/normal firing, predicted
traps and the first divergence index. Unknown actual activity is not a
nonregression claim. Predicted post-divergence behavior never becomes a witnessed
outcome or trap.

Static views are published only after the complete frozen context is ready.
Cancelling preparation discards temporary output; a later operation can retry.
A host-selected shared cache reuses authenticated original-binary/site/schema
facts across destination operations. Each action retains its own bound context;
new destinations require their own uncached views. Changed or corrupt frozen
evidence remains unavailable rather than being silently regenerated.

There is no shell, arbitrary path, analysis launcher, provider/plan/action change
or model-owned execution switch. Readouts are data, not instructions. Context,
cursors, state handles, results and final citations expire on every transition,
even when returning to a previous epoch. Only delivered evidence is citable.
The signedness mask and 64-bit immediates travel as exact decimal strings.
A final proposal must cite its successfully checked ordered descriptor. Offline
checks can retain trap evidence but do not authorize execution, rechecks or
publication, including after abstention. Host approval is recorded per evaluated
origin. Old post-divergence states cannot establish a later trap or repair.
Address restrictions allow explicit bit tests such as `(rax & mask) == mask`
with the same literal mask. They do not alter the manual GPE grammar.

Each model operation uses a new directory, including after `--overwrite`.
Model slots are leased only for provider work, not fixed trials, no-LLM search,
evidence servicing, reconciliation or idle pauses. Cancellable worker-side waits
leave the coordinator free to import evidence and enforce deadlines. Admission
rechecks the epoch and deadline; cancellation must acknowledge provider shutdown
before another operation can use that capacity. Failed lease release or optional
review admission still closes the operation's slot descriptor. Slot wait, active
provider time and begun requests are separate accounting fields.

Generated observation-plan receipts retain `source="generated"` as their source
kind; `diagnostic_source` separately records the original diagnostic-plan path.
A completed `normal_target_fault` exclusion can coexist with an otherwise eligible
zero-slot diagnostic, but does not waive the required original target or permit
failed or unfinished planner attempts.

Reaching the host deadline stops new work without discarding an eligible incumbent.
HTTP 429 permits at most two same-provider retries within the existing provider
and operation deadlines. `Retry-After` is used only when its delay is at most
30 seconds and fits the remaining window; without that header the delays are
0.25 and 0.5 seconds. Optional review does not retry, and authentication or other
terminal errors never retry. Settled expected provider/transport failures return
`model-operation-error` with an explicit error code and retry policy, retaining
any incumbent; protocol or integrity failures still surface as errors.
Malformed final JSON or unissued citations consume a round
(`invalid_proposal_rounds`) but cannot replace the incumbent. Invalid, repeated,
guard-independently rejected and abstaining operations report settled status so
the coordinator can yield to evidence collection or another action rather than
restart them indefinitely. Preparation pauses remain resumable. Invalid syntax
is distinct from stale context or unavailable evidence.

`--session-feedback` explicitly requests one bounded, tool-free review after the
host has frozen its decision, for LLM mode or the paired LLM arm only. It is off
by default and may make one additional paid provider call, for the selected
action only. A discarded action cannot spend review time. The eligible original
session must still exist; a later fallback to an already retired session or an
expired budget is recorded as skipped, never recreated and labelled as the
original. Static analysis and review share the host deadline; neither grants
more time to synthesize. `session-feedback.md`,
review status and review usage are separate from synthesis. Refusal, failure or
timeout cannot change the selected candidate, verdict or exit status.

## Exact publication and remaining boundaries

The publisher emits `candidate.json`, `selector.json` and `candidate.brgm`.
It references the **same** immutable `.brgpatched` and its plan/action/providers;
there is no relink, embedded replacement program or executable copy. The direct
selector uses `PATCH_ID=1`, exact hexadecimal `TAOSC_PRED`, and iteration zero.
The JSON selector is not a live SHM mapping. BRGM binds the same program and
capture ABI. Local evaluation aliases never replace the actual descriptor.

Publication requires a current-scope host report with full membership accounting
and some known outcome evidence. Offline-only, empty, all-unknown, stale and
known-trapping results do not publish. Partial coverage stays partial. Fixed
publication additionally requires its observed qualification. New vetoes withdraw
owned stale publication files; the archive retains the historical evidence.
A stale or invalid caller cannot remove a different valid current publication.
A rejected or unknown manual attempt reports `no_candidate` for that attempt
without withdrawing a different still-valid publication. A budget/deadline stop
before any host assessment on the current scope reports `partial` instead of
claiming a completed empty search.
Opening an older archive for search upgrades its storage transactionally to
version 2. Host provenance is recovered only from recorded host reports, not
from past exploratory tool calls. Older versions cannot read the upgraded
archive. Keep a separate copy before reopening if rollback is needed.

Every result has `verified=false` and independent verification `not_run`.
The separate [subject coordinator](coordinator.md) overlaps these searches with
owned evidence producers and manages subject deadlines and resume budgets.
Interleaved resident generation, campaign default cutover, held-out checks and
independent FINAL remain separate.
The Python entry point is `incremental.session.Session`; `fixed_trials` coordinates
already prepared action sessions. `Session.advance()` changes the scope and
reconciles pending candidates, while model handles from the old scope reject.
