# Compare saved campaign budgets

The read-only comparison command checks **declared configuration**, not repair
quality or measured resource use. It never starts a subject, rewrites an archive,
switches defaults, or approves a workflow cutover.

```sh
uv run python benchmarks/scripts/experiment.py compare "$BASELINE" "$CANDIDATE"
```

Pass two saved campaign directories containing `manifest.json`. Campaign IDs use
the same resolution as `status`, relative to the current benchmark directory.
Paths are pinned once, including `latest` links. Comparing a campaign to itself,
even through an alias, is rejected as a control comparison.

The JSON report uses `binradar-campaign-comparison-v1`. Each field is `equal`,
`different`, or `unknown`, with the original declarations and a reason. Exit 0
means all required declarations agree; exit 1 means a mismatch, missing/invalid
metadata, or a read error. A mismatch takes precedence over unknown fields in
the aggregate, but all field results remain visible.

## Required declarations

| Manifest field | Meaning |
|---|---|
| `subjects` | Nonempty, duplicate-free subject inventory; ordering does not matter |
| `mode` | `paired` or `independent`; equal slot counts across different modes are not equivalent scheduling |
| `budget_scope` | `subject-end-to-end`, including preparation and cleanup, or `frozen-consumer`, excluding separately reported source production |
| `subject_timeout` | Positive finite total subject wall-clock allowance, in seconds |
| `resource_caps.scope` | `campaign`, covering all concurrent subjects and their descendants |
| `resource_caps.cpu` | Positive finite campaign CPU allowance, in CPU equivalents |
| `resource_caps.memory_bytes` | Positive integer campaign memory cap |
| `resource_caps.disk_bytes` | Positive integer campaign disk cap |
| `jobs`, `llm_jobs`, `llm_slots` | Positive integer scheduler/provider admission limits |
| `collect_timeout` | Positive integer producer allowance for collection-only campaigns |
| `requested_arms` | Actual saved per-subject GPE arm inventory, including resumed and historical verify-only requests |
| `synthesis_only` | GPE campaigns that devote the entire subject allowance to synthesis differ from older campaigns with an evaluation window, even with the same subject timeout |

Declared `cohort` or `cohorts` identify the subject namespace. Without those
fields, only campaigns under the same resolved parent directory share a namespace.
Unqualified names from different directories are not silently treated as the same
subjects. A combined view's explicit cohort list is order-independent.

The campaign runner (`experiment.py run`) supports both `--workflow staged`
(default) and `--workflow gpe` (opt-in incremental GPE workflow), accepts
explicit `--subject-timeout`, `--cpu-cap`, `--memory-cap-bytes`, and
`--disk-cap-bytes` declarations, and writes `resources.json`
(`binradar-campaign-resources-v1`) on completion. Historical staged manifests
without those declarations still report `unknown` rather than equal-budget
acceptance; never retrofit historical manifests from guessed defaults. When
`resources.json` is present in both campaigns, `compare` includes a `measured`
summary alongside declared parity.

## Frozen original inputs

GPE can collect original SYSTEM inputs once (`--collect-only --collect-timeout
7200`), then run independent consumers with `--frozen-from SOURCE` and an optional
`--freeze-at SECONDS`. Collection has only INIT and GEN stages. Its
`frozen-corpus.json` receipt reports source-production status, retained counts,
requested/effective limits and cleanup; it is **not** a synthesis candidate or a
FINAL result. Failed or partial source production remains visible.

Frozen consumers report `budget_scope=frozen-consumer`. The requested cut selects
data; it is not elapsed consumer time or a credit against its subject budget.
Source collection cost remains separate from admission, planning, warming,
FUNCTION generation, search and provider wait. Independent evaluation runs on
its own clock outside the synthesis campaign. Unrecorded timing
is unknown, not zero. Independent two-arm launches can charge queue contention;
use separate single-arm campaigns for independent wall-clock windows.

`compare` reports `same_frozen_inputs=equal|different|unknown`, both overall and
in `frozen_subjects`, independently of `configured_parity`. Comparing a live
campaign against a frozen campaign reports `input_mode=different` and
`same_frozen_inputs=different` without adding spurious per-subject frozen policy
unknowns for the non-frozen side. Each subject compares
its namespace, source binding, `minimizer-result-ms-v1` time basis, **requested**
cutoff and ordered input digest, reading compact `state.json` cells together
with `manifest.json` `frozen_inputs` and `execution_policies` when a stage fails
before saving an attempt receipt. An omitted cutoff means all admitted inputs; it
is not a missing declaration. Different requested cuts remain different even
when they offer identical membership. Missing or ambiguous saved declarations,
including different views across retries, remain unknown. Per-subject execution
policy and budget scope checks remain separate. Different arm selections are
different configurations even when their offered inputs are equal. Arm parity
uses the saved subject requests or pinned attempt arm inventories, not just global
`--no-llm`/`--from-stage` flags. Missing or contradictory inventories are unknown.
Collection-only comparisons also check the requested `collect_timeout`. Failed
arms, named retries and declared subjects without evidence are not successful matches.

Equal offered inputs establish no pairing key, matched evidence, shared epoch or
score delta: each arm warms and generates FUNCTION evidence independently.
Status, watch, local/combined web views and saved-result exports expose source,
cut, offered/excluded counts, each arm's actual SYSTEM/FUNCTION scope, timing,
verification and gaps using saved summaries only. Refresh does not authenticate
or scan a corpus, view inventory or excluded suffix. Full exports retain receipt
references; clipboard TSV omits raw detail blobs and host paths.

The standalone verifier's optional `--verify-frozen-tail` is separate temporal-holdout evidence, not an
independent statistical sample. Its counts, labels, outcomes, gaps and elapsed
time remain under `frozen_tail`, never merged into selected-input denominators.
A requested unavailable or failing tail cannot become overall FINAL success.
Archives preserve the view receipt, row inventory and original init/producer
source tree byte-for-byte. Relative references resolve from their owning metadata
file after extraction; source-host paths are not fallback evidence. Preservation
may copy source bytes, but ordinary refreshes never do. The saved-results
collector discovers collection receipts without numbered synthesis runs; use
`--mode collection` to select source-production status explicitly. An absent
collection workdir is recorded as an archive gap, including skipped or failed
collection stages. When present, the adjacent frozen-source pin marker is retained
alongside the source; historical views do not require one.

## Cleaning up saved campaigns

Use the [dashboard management controls](../README.md#batch-cohort-benchmarksloftix)
only on original campaign logs. The comparison command remains read-only. Preserve
anything you need before deletion; downloading an archive is not automatic.

A cleanup selects complete, failed or interrupted campaigns by ID, including
history under `logs/old/`. Stage directories and TSVs must be linked from the
selected run. Independent batch logs with a coincident timestamp are not selected.
`latest` links pointing at removed logs move to remaining runs in that directory
or disappear when none remain. If the dashboard's starting run is gone, reopen
`/` to choose from the remaining history.

The data option removes **whole directories**, including contents added after
the experiment. It keeps trees that overlap another retained campaign's declared
outputs or frozen sources. Collection-only runs have no patch output. A frozen
consumer does not own its source, and deleting a named resume does not delete
the original attempt. Independent verifier outputs, manually reused trees and
external jobs are not a complete part of the campaign inventory. Stop writers
and check every listed directory before confirming. If files change, review
the new selection. A filesystem error can leave a partially removed run; check
what remains before trying again.

## Acceptance remains separate

Even equal declarations and measured resource summaries leave `matched_evidence`
as `not_assessed` and `cutover` as `not_authorized`:

- Actual CPU, peak memory, disk usage and subject elapsed time need cohort-level
  review at equal subject budgets and resource caps before switching defaults.
- Matched arms need the same sealed evidence and resident inventory, not merely
  equal subject names or independently collected live inputs.
- A smaller evaluation population is not an efficiency improvement. Keep scope,
  missing cases and domain denominators alongside outcomes.
- Saved synthesis candidates remain `verified=false`; independent verification
  (`binradar-verify-gpe`, `gpe-verification-v1`) and held-out checks remain
  explicit separate evidence.

## GPE campaign execution

Loftix and ARVO `gpe-run` recipes serialize fresh concrete-environment setup
across independent arms sharing an init workdir. Setup diagnostics go to stderr;
stdout contains only the coordinator's authoritative JSON result. Setup failure
stops the recipe before synthesis rather than producing a parseable success.

Paired publications record the shared concrete producer directory explicitly,
including the LLM arm whose search directory has no private producer. Independent
verification authenticates that producer against the generation. Live and paired
sources use the full committed corpus for concrete checks and fresh mutation
verification. Frozen consumers instead use every offered selected-prefix case;
only explicitly requested temporal-tail verification can read the excluded suffix.
A missing recorded directory is an error, not permission to silently verify only
the representative PoC. Historical publications without this locator can use a
saved coordinator layout or an explicit `--concrete-run`; genuine PoC-only checks
remain partial and cannot start fresh mutations without a concrete producer.

New GPE campaigns stop at synthesis. [Separate evaluation](coordinator.md#evaluate-a-saved-attempt)
uses an explicitly named paired or independent result; coexisting results from
another mode are not substitutes. Historical campaigns retain their recorded
verification stages. A failed paired arm
does not disqualify a separately committed, reconciled sibling, but that pair
cannot produce a matched delta. An interrupted or withdrawn publication is not a
selected result. A disabled FINAL or one skipped for lack of candidates does not
require a verification summary. A missing or inconsistent requested FINAL is
reported separately from the same attempt's saved synthesis. Failures before an
attempt receipt or FINAL summary exists remain visible as gaps; they are not
dropped from comparisons. Each stage keeps its own source and execution policy.
A missing, contradictory or withdrawn publication cannot support a matched or
verified FINAL row. Missing provider wait or held-out accounting stays unknown,
not zero; paired provider accounting and concrete held-out counts remain separate.

Archive-relative references resolve within the extracted experiment without
reapplying the original-root relocation. Absolute original references retain
that relocation and the usual saved-identity checks.

The live campaign uses the per-subject receipts for resolved policy and schedule;
the campaign manifest collects them at closure. Overview refreshes use a bounded
background cache and can briefly show loading while saved evidence is checked.
Each independent arm keeps its own stage status and log links; a successful
sibling does not hide another arm's collection error. Inspect cases loads details
on demand rather than constructing or retaining case dictionaries in overview
rows or their saved-metadata copies. Overview FINAL/tail records retain counts,
coverage, verdicts and gaps; case inspection and full exports load detailed rows.

In **Patches**, each GPE arm has a row under its subject. Read the patch
statement, origin and site → destination (zero means `exit(128)`) alongside its
synthesis status. Independent FINAL verdicts remain separate in historical
campaigns and explicit verification views. Result filters keep the whole subject
when one arm matches. The domain selector limits observation rates, not epoch
membership or the scope of a saved verdict.

**Epochs** counts sealed scopes for the action that supplied the result, not
search operations or destination trials. The smaller count shows how many had a
completed checkpoint. A live count is provisional for the current action. A
reconciled paired second arm searches just the closing scope. Missing or
inconsistent history is `N/A`, not zero. Keep the coordinator journal and its
run-local search archive with the results for historical inspection.

**First pick** shows the earliest epoch and elapsed time at which the coordinator
recorded the **published synthesis patch** as its current choice. An earlier
proposal or evaluation is not a selection. If the patch was replaced and later
regained the lead, the first selection still counts, even when another patch
finished that epoch. This is the first saved checkpoint, not the instant of an
unrecorded change inside a search operation. **Sealed** and, for frozen runs,
**Live ≥** refer to that epoch's two clocks below. A paired second arm has only
one epoch and no separate pick timestamp; its matched seal is not its pick time.
`—` means no selected synthesis patch; `N/A` means the record is insufficient.
The synthesis export includes the first epoch number, ID and elapsed times in
milliseconds. Independent FINAL results do not change this history.

A patch can stay selected while search continues. **Reports after pick** counts
completed host reports after the first recorded pick, including closing rechecks,
not evaluation reservations, individual input executions or distinct patches.
**Last switch** is a proxy for the last improvement: it timestamps a recorded
switch between two candidates in the same epoch. A new epoch's first choice is
not an improvement over a different population. A veto can also cause a switch,
so it is not proof that the score rose. **Search stop reason** distinguishes a
search pause or stop from closing reconciliation. An operation boundary alone
is not a stop reason. A completed search shows `search-deadline-reached` when
its last slice reached the saved deadline. The export retains the raw operation
reason. Missing evidence is not zero additional work or a successful stop.

Select a subject to see each epoch's SYSTEM and FUNCTION populations, last
recorded patch and next recorded host recheck. **Checkpoint** is provisional;
**Selected** identifies the published synthesis candidate. A replacement or a
missing recheck does not mean rejection. **Fixed rejected** means a fixed guard
lost qualification; **Rejected** denotes a predicate trap. A **Counterexample**
for another origin is an observation, not necessarily a veto. The reason and an
example case ID appear when saved. These are search diagnostics, not FINAL.
Expand the metadata or inspect synthesis cases. Where independent results are
available, inspect FINAL cases separately.

Epoch times are elapsed durations (`+H:MM:SS.mmm`), not wall-clock timestamps:

- **Sealed after** is when the coordinator fixed the epoch's membership, not
  when the search finished. It includes time spent before the chosen destination
  started. A matched paired second arm uses the same closing seal.
- **Live lower bound** (frozen only) is the latest original result time among
  the SYSTEM inputs actually in that epoch, measured from the original minimizer
  start. For example, a last input at `+0:02:10.500` means that this scope could
  not have been available earlier on that source timeline. It is **not** the
  freeze cutoff or a prediction of live search completion. Warming, FUNCTION
  generation and scheduling may delay a live seal. An epoch adding only FUNCTION
  cases can have the same bound as its predecessor.

Missing or inconsistent timing is `N/A`. The two clocks have different origins;
do not add them together.

The three percentages describe the **selected synthesis** only. Each shows its
numerator and denominator. **Target removed** counts target inputs that ended
normally or with a different crash. **Target → normal** counts only normal
terminations. Both omit unknown target outcomes. **Branch match** counts comparable
normal controls with the neutral hit count and no repair or trap, using the saved
GPE regression comparison. It is not a comparison of every program branch. `N/A`
means there is no usable denominator. FINAL repair and normal-preservation counts
are separate; they never substitute for these rates. Paired percentage-point
differences require matched evidence and equal, nonzero denominators.

The Patches view fetches full GPE export rows on demand and authenticates the
saved metadata checksum before loading deferred cases. Once downloaded, that
export snapshot stays fixed; changed or missing metadata before the first
download requires refreshing the view. Clipboard TSV uses one
`Subject` column and omits raw metadata, case-detail blobs and host paths; full
saved-result downloads retain their detailed fields. Page copies remain separate
from the full filtered export. Explicit `--exp` discovery
with `--runs all` includes saved GPE attempts and numbered staged runs when both
are present. Legacy `--workdir` discovery does not silently add sibling GPE
attempts; select `--mode gpe` or an explicit GPE `--run-dir` to collect them.

The [subject coordinator](coordinator.md) and `--workflow gpe` remain opt-in;
the ordinary staged workflow default is unchanged until equal-budget cohort
comparison is completed.
