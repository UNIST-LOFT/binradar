# Predicate synthesis from prepared evidence

Predicate synthesis chooses an ERM guard for an already selected repair action.
Manual, no-LLM and LLM modes use the same prepared evidence, canonical predicate
semantics, evaluator and cached-runtime publisher. They do **not** select a new
patch site, discover a new fault, or prove that a repair is correct.

This guide covers defensive checks of a known-failure patch. Preparation and
selection are described in [workflow.md](workflow.md); the exact supported
predicate language is in [patch-formats.md](patch-formats.md). The
[project README](../README.md) places synthesis before independent BinRadar
`FINAL` verification.

## Fixed inputs and supported scope

The consumer starts with an authenticated selected ERM and a frozen schema-3
dataset. Supported families are explicitly `ERM generic` and `ERM CWE-805`:

- The patch location is nonzero and fixed. The destination and family are fixed
  too. Destination `0` means the selected action is `exit(128)`, not a null jump.
- Generic expressions are **jump-if-nonzero**. CWE-805 expressions describe
  **safe flow** over allocation clamps; their polarity is different.
- Bound `oN` observation slots extend these grammars, not the consumer's memory
  access authority. Registers, captured stack cells and slots are observations,
  not complete arguments, pointer types or arbitrary process memory.
- CWE-805 additionally requires compatible allocator evidence and enough captured
  stack bytes for every referenced cell, including cells in skipped branches.
- A selected Single is not a synthesis input. Its fixed-artifact checks and
  ordinary verification follow a separate path.

Dataset preparation freezes the original and cached executable, E9 metadata,
invocation and original PoC, patch identity, runtime manifest
`brpatches.sbsv` (v3), observation binding, case inventory and producer evidence.
Available static views are frozen too. Missing views remain unavailable; setup
success is not candidate acceptance. Old runtime tables or incompatible datasets
must be regenerated, not renamed or relabelled. Current package readers accept
BRCH v3/v4 captures; use compatible producers, runtimes and readers together.

Keep prepared inputs, runtime, environment and toolchain unchanged during a
session. Each writer needs its own output and writable candidate cache. Loads
check structure and required artifacts; consumed evidence is authenticated at its
use boundary. This is not continuous filesystem-change detection. A full payload
audit is explicit:

```sh
uv run --project utils/taosc-llm taosc-llm-evaluate \
  --dataset DATASET --verify
```

### The population is part of the result

A runner's warm-up budget can restrict the system cases admitted to synthesis.
It records original/selected counts and exclusions in `synthesis_scope`; a reduced
population has a bound scope record. Tools, search, ranking, resume and publication
all use that same population. The original PoC and all function cases remain in
scope. Warm-up exclusions do not modify the original dataset or constrain an
independent `FINAL` run. A standalone warm-up does not silently restrict later
independent evaluations.

Only authenticated complete zero-hit baseline evidence can exclude a case as
unreached. Missing or truncated evidence is not zero-hit. Once a case is admitted,
a candidate timeout, unknown outcome or lost capture cannot remove it to improve
the score.

The opt-in [GPE evidence pool](incremental-evidence.md) instead binds each
comparison to an immutable epoch. Its growing pool is not a schema-3 dataset and
cannot bypass the completed-inventory checks above. [Unified GPE synthesis](gpe-synthesis.md)
uses those sealed epochs and failure-polarity statements, not the legacy predicate grammar.

## Three ways to consume the dataset

Commands below run from the project root against **existing prepared evidence**;
`DATASET` and output names stand for caller-chosen directories. Use fresh output
directories and keep the dataset with the result.

### Manual: evaluate an explicit hypothesis

First inspect a predicate without permitting execution:

```sh
uv run --project utils/taosc-llm taosc-llm-evaluate \
  --dataset DATASET --predicate 'rax <= 0' --offline
```

Then, if the fixed host execution policy is appropriate, evaluate and publish the
same hypothesis through the manual path:

```sh
uv run --project utils/taosc-llm taosc-llm \
  --dataset DATASET --predicate 'rax <= 0' \
  --output MANUAL_RESULT --execution-workers 4
```

The expression is a generic grammar example, not a recommended repair condition.
Manual mode makes no provider call. It uses candidate-owned execution and the
shared publication checks; it does not bypass trap admission. Direct evaluation
alone produces evidence, not a published candidate.

### No-LLM: bounded deterministic search

```sh
uv run --project utils/taosc-llm taosc-llm-no-llm \
  --dataset DATASET --output SEARCH_RESULT --execution-workers 4
```

This mode invokes no provider, Pi session or REA during search. The runner's
`--mode no-llm` is the default and also skips REA during dataset preparation.
Direct searches default to `balanced`; `--search-policy stratified-v2` opts into
bounded observation-aware proposals. Observation-planning runner paths select
that policy by default; with zero slots it uses the balanced pool/schedule.

Search has separate proposal, prediction and actual-evaluation stages:

1. Build a bounded typed atom pool from supported operands, constants and
   authenticated captured values. Observation-aware proposals include ordered
   validity guards and bounded relations; they add no new memory reads.
2. Use truth/trap predictions and a bounded diverse frontier to schedule ordered
   compositions. Equivalent predictions share scheduling opportunities, not
   outcomes. New captured states can distinguish previously equivalent proposals.
3. Evaluate complete candidates through the canonical host evaluator. Only actual
   authenticated outcomes can justify result selection or clause ownership.

Generic search builds ordered ORs of conjunctions. Clause introduction records
its newly repaired target cases; refinement must preserve those immutable owners
both with the original prefix and in the whole program. Repair credit requires a
compatible neutral target, an actual normal candidate outcome and a fired repair
branch. Unknown-to-normal, another crash, or normal execution without firing
cannot establish ownership.

CWE-805 search preserves the whole safe tree evaluated against **one clamp at a
time**. Combining independently reduced jump decisions is not equivalent.
Order, repeated visits, zero pairs and traps remain significant. Search-internal
duality does not add a general runtime NOT operator.

The best evaluated result archive is independent of the working branch's stricter
ownership obligations. An eligible evaluation can improve the archive even when
it cannot commit a clause refinement. Budget/exhaustion stops select that archive,
not the most recent draft.

| Standalone search limit | Default |
|---|---:|
| Search admission time | 10,800 seconds |
| Evaluation admissions, including neutral baseline | 512 |
| Atoms / beam width | 1,024 / 12 |
| Clauses / factors per clause / operand depth | 12 / 6 / 2 |

These are bounds on search, not a reservation or count of target executions.
One evaluation may cover many cases; predictions and authenticated reuse are not
new executions. The admission deadline is not a hard whole-process deadline:
in-flight work, authentication and publication can finish afterward.

Resume with `--resume` on the same output, dataset, limits, policy, worker and
replay settings. Spent budgets persist; a completed session does not receive a
fresh budget. Compatibility versions and artifact/evidence identity govern reuse,
not ordinary Python source-file edits. Preserve the full append-only journal and
its referenced payloads; do not hand-edit or rebind it to another corpus.
Cancellation does not promote an unfinished draft.

Two independent patience limits can return an explicitly partial result:
`partial-evidence-stalled` for remaining evidence gaps, and `objective-stalled`
when unresolved targets include other crashes. Their defaults are 32 and 8 distinct
evaluations since archive improvement; zero disables each independently. Both
require at least one actual covered target, zero known designated-target crashes
and zero comparable branch regressions. A proved normal-without-repair target
blocks them. Neither stopping condition establishes repair or completeness.

### LLM: a proposer behind host-owned tools

The runner's `--mode llm` consumes the same kind of dataset and publishes through
the same evaluator. Provider setup is outside this guide. The model receives
bounded context and frozen analysis, not execution authority over the checkout.

| Host tool | Meaning |
|---|---|
| `get_patch_context` | Fixed family, site/action, grammar and bounded PoC context |
| `get_function_analysis` | Available frozen procedure facets and site windows |
| `list_cases` | Scoped, filtered case discovery with query-bound cursors |
| `get_case` | Authenticated case evidence and paged hit/observation details |
| `evaluate_predicate` | Canonical offline inference; no target or replay access |
| `test_candidate` | Fixed-policy host evaluation and eligible explicit replay |
| `get_candidate_result` | Feedback for an already issued result handle |

There is no shell, arbitrary file access, live analysis invocation, subagent,
endpoint discovery or model-controlled oracle. The model cannot change the
family, dataset, case policy, target or execution settings. Binary text and
analysis are untrusted data, not instructions.

Discovery examines at most 64 scoped cases per window and displays at most three
examples per outcome. Continue an unchanged query with its returned cursor even
when a partial window has no matches. `get_case` pages at most three hits;
`include_all_obs=true` requests all bound slots on those hits. A missing displayed
value is not necessarily an unavailable observation, and a short preview is not
the complete capture. Instruction or pseudocode views do not prove register types
or destination safety.

A final proposal has seven fields: `schema_version` (1), `context_id`, `decision`,
`predicate`, `evidence_ids`, `assumptions`, and `reason`. A candidate must match an
expression successfully checked in that session under its canonical **ordered**
descriptor; abstention uses a null predicate. Only issued evidence handles may be
cited. Whitespace/parenthesis normalization cannot change guard semantics or
identity. Model proposals additionally reject suspected absolute address cutoffs;
this heuristic is neither a type guarantee nor a restriction on manual grammar.

Refinement allows 1–16 rounds (default 4), sharing one cumulative 10,800-second
synthesis budget by default. A repeated evaluated proposal ends refinement rather
than becoming a new measurement. A final descriptor already host-tested in the
same run can reuse that authenticated report. For an existing result, retrieve
feedback instead of testing merely to reread it: repeated tool tests are not an
unconditional result-level execution memo. Round/budget stops or later abstention
can retain an eligible incumbent. A best evaluated checkpoint is still not a final
proposal or publication. Optional tool-free session review is fallible commentary
and cannot change the frozen host result.

## What the evidence can establish

Concrete (`system`) and mutation (`function`) cases have different reference
origins. Keep their denominators and target identities separate:

| Evidence | Interpretation |
|---|---|
| Original concrete baseline | Outcome of the original executable on the frozen input |
| Same-artifact neutral `p0` | No-repair control on the cached runtime; not original-artifact registers |
| Candidate observation | Actual candidate outcome and, when complete, ordered activity |
| Mutation reference | Its own artifact's committed unmutated patch-0 attempt 1; not the concrete oracle |
| Mutation write set | Recorded writes, not a heap/stack/process snapshot |

Current finding-stopped evidence records an admitted memory violation with unknown
eventual process outcome. It can reject a candidate; it is not a guest signal,
normal termination or repair. Historical evidence retains its recorded policy.
Timeouts, incomplete attempts and mismatched evidence remain unavailable.

Outcome reuse requires authenticated artifact/family/selector identity, a recorded
descriptor that reproduces its **entire recorded ordered branch vector**, and an
equal entire candidate vector. For example, matching the first two visits of a
three-visit capture is insufficient. Length, order and repeated visits matter;
last-hit equality or equal sets of hits are not substitutes. After the first
branch divergence, old states cannot establish the actual later outcome, trap or
repair activity. See [capture.md](capture.md).

Divergent concrete cases may execute under the host's fixed policy. Function
cases remain offline unless the host explicitly supplies the dataset's own
resident `--replay-socket`; only eligible retained mutation IDs can replay.
A socket does not recreate missing plans, restore a process from BRCH, or authorize
a new corpus. Offline mode, `execute=False` and `evaluate_predicate` never access
replay. Missing retained evidence leaves a divergent function case unavailable.
The ordinary and paired runners still wait for the closed inventory before
freezing their datasets. Live replay availability during generation does not
satisfy that wait. The bridge accepts earlier status records without the
incremental progress fields. See [replay.md](replay.md).

Actual activity is `fired`, `not_fired`, `zero_hits`, `trapped` or `unknown`.
Only a complete empty capture proves zero hits. Branch values 0/1/2 mean original
flow, selected repair action and predicate trap. A fired branch followed by a target
crash is still a rejection. Predicted firing is not actual activity.

## Ranking submissions without overstating success

All modes share known-trap admission. A confirmed complete-predicate trap vetoes
final ranking/publication before quality comparison, including traps on nonowner
cases or traces with both firing and trapping hits. Trap-capable atoms can still
form a safe guard-first composition, but the complete expression must be checked
again. A speculative trap on old states after divergence is not a confirmed
reachable candidate trap; a later clean or unavailable report cannot erase a
confirmed rejection for the same descriptor.

Among eligible candidates, selection compares:

1. Designated target-crash counts on **shared known-outcome case IDs**.
2. If tied, authenticated branch regressions on **shared comparable case IDs**.
3. If still tied, retain the incumbent—there is no expression-cost tiebreak.

Target improvement therefore takes priority over branch preservation. A normal
control's unequal complete vector counts as a branch regression even if the
candidate also exits normally. Normal-to-other-crash with an equal vector is a
separate diagnostic, not an extra selection penalty. Losing observations cannot
manufacture an improvement; unrelated evidence gaps do not veto a demonstrated
improvement on shared support.

Read target counts, unknowns, comparable-vector denominators, other crashes,
baseline gaps and coverage separately. `reject_same_crash` rejects;
`not_rejected` means only no observed designated-target rejection under the
available evidence. It can coexist with unavailable cases. Target-to-other-crash
is observed absence of that target, **not** normal repair. Stronger repair/ownership
metrics require neutral target-to-actual-normal plus firing; legacy strict quality
is diagnostic, not the selection rule. An observed objective minimum is not a
universal or held-out minimum.

For matched submissions, hold fixed the runtime, plan, inputs, scope, oracles,
execution policy and available retained mutations. Sharing a prepared plan/build
alone does not share a live mutation snapshot. Runner `--mode paired` freezes one
population for both arms, shares completed neutral warming, and keeps candidate
caches separate. Compare its matching arm records and `paired_evidence`, not
unrelated latest successes. Shared resident reuse also makes arm timings
nonindependent.

Read saved submissions without executing them:

```sh
uv run --project utils/taosc-llm taosc-llm-collect-results \
  --run-dir RESULT_A --run-dir RESULT_B --format json --output -
```

Collection reports saved selections; it does not rerank, reevaluate or promote
checkpoints. `target_status=target_absent` is not a success verdict. Missing scores
or zero denominators are unavailable, not zero failures. Completed quality or
budget outcomes can exit 0 with residual targets, partial evidence or no candidate;
operational, integrity, storage and replay failures are a different axis.

## Publication and the actual handoff

Publication binds the predicate to the **same frozen `.brcached` bytes used for
evaluation**. It does not compile, relink or emit a new fixed executable. The
binding checks dataset and observation identity, selected scope, canonical
descriptor, known-trap admission, the exact selected evaluation and case coverage
including the applicable original PoC. Having a report row for every required
case does not mean every outcome is known.

| Handoff | What must remain available |
|---|---|
| Prepared dataset | Manifest, frozen runtime and metadata, observation plan/binding, inputs and referenced captures |
| Selected evaluation | Exact authenticated report and its referenced candidate/control evidence |
| Published binding | Cached artifact identity, family/site/action, expression and descriptor, evaluation digest and explicit activation |
| Saved result | Lifecycle, termination, scope, objective, admission, publication and verification as separate fields |
| Resumable no-LLM session | Full journal, payload dependency closure and spent-budget identity—not just the selected expression |

Manual/LLM outputs put their saved result in `run.json` and an eligible binding in
`candidate.json`. No-LLM returns `result_record` for its saved result; the
publication is journal-backed and its selected evaluation remains plain JSON.
Runner outputs additionally identify preparation, dataset, synthesis result and
scope. Follow these recorded references rather than guessing a directory or
choosing the newest candidate. Preserve recorded capture encodings and paths.

Activation is explicit:

```text
PATCH_ID=0
TAOSC_PRED=<published descriptor>
BRCACHE_STACK_SIZE=<prepared size>
```

This describes the cached-runtime contract, not a portable standalone patched
binary. `PATCH_ID=0` alone is **not** the neutral switch in direct-descriptor mode;
`TAOSC_PRED=p0` is neutral. Do not detach a descriptor from its runtime, plan,
stack size, evidence or action binding.

Publication records `publication_status=published`, `verified=false`, and
`binradar_verification=not_run`. It authenticates the binding, not general repair,
functional/output equivalence, global search optimality or unseen-input safety.
Identical executable bytes also do not eliminate address, stack-layout or external
state sensitivity on a future execution. The grammar's source/descriptor/depth
limits and parser remain authoritative; eager bitwise expressions do not guard
traps, unavailable slots need preceding short-circuit validity guards, and
CWE-805 whole-clamp size checks do not prove pointer-plus-width containment.

Native candidate execution has caller/container permissions. Private copies,
authentication, environment controls, deadlines and cleanup are **not a security
sandbox**; outer deployment owns isolation. LLM tool isolation does not change
that native boundary. Independent BinRadar `FINAL` evidence remains separate:
see [verdicts.md](verdicts.md).
