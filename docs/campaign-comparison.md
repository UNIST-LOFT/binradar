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
| `budget_scope` | `subject-end-to-end`, including preparation and cleanup |
| `subject_timeout` | Positive finite total subject wall-clock allowance, in seconds |
| `resource_caps.scope` | `campaign`, covering all concurrent subjects and their descendants |
| `resource_caps.cpu` | Positive finite campaign CPU allowance, in CPU equivalents |
| `resource_caps.memory_bytes` | Positive integer campaign memory cap |
| `resource_caps.disk_bytes` | Positive integer campaign disk cap |
| `jobs`, `llm_jobs`, `llm_slots` | Positive integer scheduler/provider admission limits |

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
verification authenticates that producer against the frozen generation and uses
its full committed corpus for concrete checks and fresh mutation verification.
A missing recorded directory is an error, not permission to silently verify only
the representative PoC. Historical publications without this locator can use a
saved coordinator layout or an explicit `--concrete-run`; genuine PoC-only checks
remain partial and cannot start fresh mutations without a concrete producer.

Campaign verification selects the requested paired or independent result layout;
coexisting results from another mode are not substitutes. Saved collector and
monitor views keep synthesis unverified and display independent FINAL evidence
separately.

The [subject coordinator](coordinator.md) and `--workflow gpe` remain opt-in;
the ordinary staged workflow default is unchanged until equal-budget cohort
comparison is completed.
