# BinRadar

Binary-only patch verification, test generation, Single-first patch selection,
and extended observation planning for binary patching tools.

[BinRadar field guide](docs/README.md) · [Reading a verification result](docs/verdicts.md) · [Standalone GPE/1 specification](docs/gpe.md)

> **Evidence boundary:** Candidate generation, Single-first selection, and
> observation planning are diagnostic or preparation stages—not proof of repair.
> Only a completed BinRadar `FINAL` verification run evaluates patch candidates
> against concrete and mutation tests.

---

## Quick Setup

### Prerequisites
- Linux x86-64 (Ubuntu 22.04 Docker recommended; see `docker/fuzzolic-runner/Dockerfile.Ubuntu2204v2`)
- [`uv`](https://docs.astral.sh/uv/) (Python 3.10+), [`just`](https://github.com/casey/just), GNU `parallel` (for batch runs)
- [GNU Guix](https://guix.gnu.org/manual/en/html_node/Installation.html) configured with `utils/channels.scm` (`guix pull --channels=utils/channels.scm`)

### Clone and install
```sh
git clone https://github.com/UNIST-LOFT/binradar.git
cd binradar
git submodule update --init --recursive
uv sync --locked
```

The local checkout includes `binradar.gpe_collection`, the shared saved-GPE
collector used by the matching `utils/taosc-llm` checkout. Keep both Python
checkouts synchronized when running from source; package versions remain
unbumped until stabilization.

When upgrading, rebuild the tracer and rerun setup for cached workdirs, including
patch-zero generation. The runtime table is now `brpatches.sbsv` (v3); old JSON
manifests and evidence bound to them cannot be renamed or reused as v3. Keep old
runs intact and regenerate dependent captures and prepared datasets separately.
Concrete feedback now uses per-case `.sbsv` journals; readers can still read
legacy `.jsonl` journals when no SBSV file exists.

The tracer's `coverage-v9` policy ends an analysis execution at its first admitted
memory violation instead of waiting for a later hardware crash. A completed
`finding-stop` is an oracle failure with unknown eventual process outcome, not a
normal exit or proof of repair. Timeouts and incomplete captures remain unusable.
Upgrade Python and the rebuilt tracer together and start a fresh `--run-id n`:
compact BINRADAR evidence is v6 and mutation sidecars are v5. Historical runs stay
readable under their recorded policy; do not relabel or resume them as v9.
A matching fault now requires the same source, target signal (for guest signals),
and site. For shared-library faults attributed to a main caller, the library and
enclosing function must also match; without symbols the instruction offset is used.

Rebuild `afl-qemu-trace` with the matching `libqasan.so` when upgrading the
concrete verifier. [Temporary campaigns](docs/workflow.md#frozen-system-inputs)
build both from checkout sources in Guix by default. E9 probes require `--e9-original-entrypoint`: the shadow
stack can fall back to the original ELF entry only after it executes. Use the
same build for init, concrete generation, selection and synthesis, including
any `BINRADAR_QASAN_QEMU` override. Start a fresh campaign after changing
engines; do not relabel old observations.

Verify the CLI installation:
```sh
uv run binradar --help
uv run binradar-select-patch --help
uv run binradar-plan-observations --help
```

*(Optional)* Build the runner Docker image from the repository root after the recursive submodule checkout. The runner builds AFL++ and QEMUAFL from `utils/binradar-aflplusplus` and sets `AFL_PATH` to that same build.
```sh
docker build --build-arg UID=$(id -u) --build-arg GID=$(id -g) \
  -t fuzzolic:2204 -f docker/fuzzolic-runner/Dockerfile.Ubuntu2204v2 .
```

---

## Experiment Workflows

### Workflow 1: Single-First Selection + ERM Synthesis (Recommended)

This is the synthesizer-independent pipeline. BinRadar owns corpus generation,
Single-first selection, observation planning, and final verification; any ERM
synthesizer (such as [`utils/taosc-llm`](utils/taosc-llm/README.md)) consumes
the published `patch-selection.json` and `observation-plan.json`.

```text
1. taosc-init                 -> init workdir (patch location, weakness, destinations)
2. br-gen-con                 -> original-only concrete corpus (out/br-gen-con)
3. binradar-select-patch      -> fresh <workdir>-patch with patch-selection.json
   ├─ Single accepted         -> check .brpatched with BINRADAR mutations (FINAL is separate)
   └─ ERM selected            -> 4. plan observations (observation-plan.json, BRCH v4)
                              -> 5. synthesize predicate (no-llm / llm / other)
                              -> 6. run BinRadar FINAL & collect results
```

#### Single subject (`benchmarks/loftix/<project>/<cve>`)
```sh
cd benchmarks/loftix/binutils/CVE-2017-14745

# 1. Initialize upstream artifacts (rejects existing workdir)
just taosc-init workdir

# 2. Generate original-only concrete test corpus
just br-gen-con workdir

# 3. Run Single-first selection -> creates workdir-patch
just binradar-select-patch workdir

# 4. For selected Single only: verify the fixed artifact without synthesis
just post-patch single workdir-patch

# Alternatively, for selected ERM: plan extended observations once (reusable by all synthesizers)
just post-patch plan workdir-patch

# 5. Synthesize ERM predicates with taosc-llm (see utils/taosc-llm/README.md)
just post-patch no-llm workdir-patch
just post-patch llm workdir-patch
```

#### Batch cohort (`benchmarks/loftix`)
Edit `exp.list` to choose subjects (one `<project>/<cve>` per line). For a **fresh**
Loftix campaign, run `just experiment-taosc-llm workdir-trial-01` from `benchmarks/loftix/`.
After selection, Singles run `post-patch-single` under the ordinary job limit;
ERMs enter preparation and independent no-LLM and LLM synthesis. To check only
retained Singles, use `just experiment-taosc-llm WORKDIR --from-stage post-patch-single`.
This rerun skips ERMs, does not call a provider and does not repeat selection.
`MUT` reports `rejected`, `not_rejected`, or `unavailable`, separately from job
success. At the BinRadar time or representative-run budget limit, MUT judges completed comparisons only:
`not_rejected` with `partial` coverage means no counterexample was found in
that subset. Exhausting the mutation queue after a symbolic query/expression
capacity cutoff likewise retains the observed verdict with `partial` coverage.
Individual unusable observations or failed attempts are skipped, not counted as
passes; usable comparisons survive, including before `failure-limit`, with
`partial` coverage. No usable observations means `unavailable`. A mutation-only
check never sets `verified=true`.
The full campaign **makes provider requests** using the
[taosc-llm configuration](utils/taosc-llm/README.md#setup). It does not run FINAL.
A failed subject is excluded from later stages and makes the overall exit nonzero.

Campaign defaults are `--jobs 50 --llm-jobs 10 --llm-slots 3`. Up to ten independent
LLM runners can be active, including at most three synthesizing in the shared
local pool. The others can prepare, warm or wait for a slot. Synthesis includes candidate evaluation and review, not just
HTTP requests. Waiting runners retain their resident processes. Use
`--llm-jobs 3 --llm-slots 3` for the previous concurrency. Paired runners count
against `--jobs`, not `--llm-jobs`, and share `--llm-slots` for the LLM arm.

From the launch directory, run `just experiment-web [RUN] [--bind ADDRESS] [--port PORT] [--destructive]` and
open `http://127.0.0.1:8080/` (default). The dashboard pins `latest`
on startup unless you specify a run ID or campaign directory. **History** shows
run IDs and workdir names. From `benchmarks/`, each combined run appears once
alongside standalone Loftix and ARVO runs. Cohort links still work; launch from
one cohort to limit access to that cohort.

In **History**, check multiple runs and click **Merge selected** to view their
subjects together. For each subject in each cohort, the most recently started
campaign supplies the entire row, including failed, running or skipped stages.
Selection order does not matter. **Progress**, **Patches**, logs and **Copy TSV**
use that row’s source run and workdir. Bookmark the merged URL to reopen the
same selection, or click a run name in History to return to one campaign.

**Manage experiments.** The dashboard is read-only by default, even on localhost.
Start `just experiment-web --destructive` to enable archive creation, download and
permanent deletion. For a second dashboard on a trusted network, for example:

```sh
just experiment-web --bind 0.0.0.0 --port 8081 --destructive
```

**Anyone who can reach this port can download and permanently delete experiments
without authentication.** Use a trusted network or SSH forwarding. Only the server
started with this option allows changes. Extracted archives, standalone saved
results and custom directories outside the campaign log layout remain read-only.

**Preserve an experiment.** On that dashboard, open the run or
merge it with its partial restarts. Use the cohort filter for just Loftix or
ARVO. Choose **Preserve → Create archive**. `.tar.xz` usually saves space;
`.tar.gz` compresses faster. The server writes one archive at a time to
`logs/archives/` under the dashboard’s launch scope. Keep the dashboard server
running until it shows the file path and download link. You can also transfer
the file directly between servers with `scp` or `rsync`.

- Only settled campaigns (including failed or interrupted ones) can be saved.
  Stop other writers to those workdirs first. This copies what exists **now**,
  not earlier contents of an overwritten directory. Reserve space for the archive.
- Search, status and patch filters do not trim the archive. It keeps the selected
  runs’ original logs, subject workdirs, patchdirs and separate plan directories,
  including displaced attempts. Shared directories are stored once. A cohort-only
  export uses its matching local campaign logs; it never substitutes the other cohort.
- Workdirs and logs can contain sensitive data. Share only with trusted recipients.

**Delete experiments.** Stop other writers and finish any archives first. In
**History**, check the runs to remove (the current selection is already checked),
then **Delete selected…**. Review the paths, uncheck the data option for logs only,
type `DELETE` and choose **Delete permanently**. There is no undo. Saved archive
files stay in `logs/archives/`.

- Deletion covers whole settled runs, not filtered rows. Select a combined run
  from `benchmarks/` to remove its matching local logs too. The preview lists
  stage logs and TSVs, workdirs, patchdirs and separate plans. Removing logs can
  remove prior selection evidence used by a retry.
- The dashboard keeps data shared with retained campaigns and pinned frozen
  sources. Check the preview for manually reused paths: the dashboard cannot
  discover every external user of a directory. Logs-only deletion leaves data
  on disk without its History entry. See [cleanup scope](docs/campaign-comparison.md#cleaning-up-saved-campaigns).

**Reopen an archive.** On the other server, extract the trusted archive in a fresh directory. From
`benchmarks/` in a compatible checkout, point the dashboard at the directory
containing `archive.json`, **not** a nested campaign or `latest`:

```sh
mkdir /tmp/saved-experiment
tar -xf /path/to/experiment-RUN.tar.xz -C /tmp/saved-experiment
just experiment-web /tmp/saved-experiment/experiment-*/
```

The dashboard reopens the same merge and maps recorded paths to the extracted
`data/` tree without rewriting evidence. **Patches** needs a matching
`utils/taosc-llm` checkout with `collect_report(..., relocate=...)`. Inspect
`archive.json` for subject sources, missing directories and omitted paths
(including external workdir links and special files). This is an analysis copy,
not a runnable environment, proof of repair or a way to resume jobs.

In **Progress**, sort by whole subject or by any stage (running first, longest or shortest). **Hide stage times** hides
the cell durations without changing the sort. Click a stage (including **GPE-NL** or
**GPE-LLM**) for stdout/stderr. Click a subject name to open its **Patches**
details for the selected run or merge. The viewer
uses Python's standard library and bundled HTMX, with no CDN or frontend build. Ctrl-C stops the dashboard, not the campaign. For remote
access, prefer SSH port forwarding. On a trusted network, `just experiment-web
--bind 0.0.0.0` listens on all IPv4 interfaces. Anyone who can connect can read
campaign histories and logs without authentication.

The **Patches** tab uses the local `utils/taosc-llm` collector sources (no
installation) to compare saved NO-LLM and LLM candidates. Keep their run directories
available. **Hide Single** is the default, including after Reset. Choose **All
patch types** or **Single only** to see native selections, including explicit
Single skips on downstream reruns. **Prior SELECT** identifies saved evidence
from a unique matching earlier selection, not a new evaluation. The **post-patch-single**
line shows the mutation verdict, coverage, observed and committed counts, normal
branch differences, stop reason and any rejection or gap reason and iteration.
These are separate from the selector’s concrete observations and are not FINAL.
Single reports observed crash → normal (all crashes and targets separately) and normal → normal
counts. On normal → normal cases **Branch 0 only** means no repair fired on a
complete, nonempty candidate trace. **All 0 + same hits** also requires the
original and candidate hit counts to agree. **Branch match** needs both vectors; native
originals normally store hit counts only, so equality is then N/A.
**Copy TSV** copies the
filtered, sorted table for pasting into Google Sheets, one subject per row with
both arms, predicates, percentages and separate counts. **Copy page TSV** copies
only the current case page. If automatic copy is blocked, copy the selected text
manually. Unpublished checkpoints are labeled separately. Select a subject for addresses and per-domain metrics;
**Inspect cases** loads individual observations. **Known outcomes** counts normal
terminations and both kinds of crash over all cases, including unknowns in the
denominator. It is not a pass rate. **Target removed** (including transitions
to other crashes) and **Target → normal** exclude unobserved/unknown outcomes
from the denominator (`target_baselines - target_unobserved`). Branch match measures comparable
normal-control vectors only. These observations are not FINAL verification.
Campaign **Progress** reads scheduler state without loading GPE results. For staged
campaigns, `experiment-watch` and `experiment-status` also skip candidate reports.

**GPE campaigns** stop after synthesis. The full `--subject-timeout` is the
subject's synthesis budget; no time is set aside for independent verification.
Patches shows each arm's patch, synthesis rates and search history. See
[reading GPE patch results](docs/campaign-comparison.md) for the comparison rules
and [separate evaluation](docs/coordinator.md#evaluate-a-saved-attempt) for checking a saved patch.
To inspect **already saved GPE metadata**, pass the directory containing `result.json`
(or standalone publication `candidate.json`) as the existing `RUN` argument to
`experiment-status`, `experiment-watch` or `experiment-web`. These explicit saved
views show coordinator status, candidate/checkpoint, scope and coverage separately
from Single/ERM results. Synthesis stays **unverified / not_run / not FINAL**;
independent FINAL records are displayed separately and never inferred from a
candidate. Saved metadata never changes a campaign's scheduler status. Viewing
results starts no stages, execution or verification and does not change defaults.
See [saved-result collection](docs/coordinator.md#read-saved-results-paired-execution-and-independent-verification).

For smaller batches, existing artifacts or a shared live corpus, use the stages
separately instead. Start at the first unfinished stage; do not replace a concrete
corpus referenced by an existing selection.
```sh
cd benchmarks/loftix

# Initialize workdir (patch-location, patch-destination)
just run taosc-init workdir

# Generate concrete inputs that reaches patch location
just run br-gen-con workdir

# Run Single-first selection across exp.list (creates <workdir>-patch per subject)
just binradar-select-patch workdir exp.list 4

# Inspect how many subjects selected ERM vs Single
just post-patch-list workdir-patch exp.list

# Check selected Singles on the original PoC with the BINRADAR mutation phase
just post-patch single workdir-patch exp.list 4

# Run post-selection stages for the selected ERM cohort
just post-patch plan   workdir-patch exp.list 4
just post-patch no-llm workdir-patch exp.list 4
just post-patch llm    workdir-patch exp.list 2
# Or replace the two synthesis commands with a matched run:
# just post-patch paired workdir-patch exp.list 2
```

Batch logs are written under `benchmarks/loftix/logs/`. To aggregate synthesis
results, see [`utils/taosc-llm/README.md`](utils/taosc-llm/README.md#result-collection).

#### ARVO cohort (`benchmarks/arvo`)

Use the individual subject and batch stages under [`benchmarks/arvo`](benchmarks/arvo),
independently of the Loftix cohort. Run `experiment-taosc-llm` and `experiment-web`
from either cohort for a local view, or from `benchmarks/` for a combined campaign
with a shared job budget and cohort-qualified subject names.
Recipes resolve local Guix packages through `LOFTIX_ARVO_PATH` (default
`/home/shhan/code/loftix`); set it to an empty string after channel publication.
Direct Python commands instead require `GUIX_PACKAGE_PATH` explicitly.

`exp.list` contains the enabled cohort. Each enabled subject has one
byte-identical Loftix PoC preserved under its original filename, a `config.env`,
and no `arvo-meta.json`. The remaining `skip.config.env` subjects are disabled
placeholders; the `exp.tier1.list` / `exp.tier2.list` and
`exp.cli.list` / `exp.harness.list` lists describe that earlier placeholder
catalog and do not partition the enabled `exp.list` cohort.
Registration does not imply E2E readiness: run `taosc-init` and inspect its
artifacts before concrete generation. Tracer fault-reference mismatch,
access-PC agreement, and unchecked fix contrast remain separate checks.

```sh
cd benchmarks/arvo
just run taosc-init workdir exp.cli.list 4
just failed taosc-init failed.list
just success taosc-init ready.list
# Run downstream stages only for successfully initialized subjects.
just run br-gen-con workdir ready.list 4
just binradar-select-patch workdir ready.list 4
```

---

### Workflow 2: Classic Taosc Patch Generation + BinRadar Verification

Use this workflow when you already have candidate patches (e.g., from `taosc-fix`)
and want to filter and verify them with BinRadar.

#### Single subject
```sh
cd benchmarks/loftix/binutils/CVE-2017-14940

just build          # build vulnerable binary via Guix
just taosc          # run taosc-fix into workdir/
just setup          # classify, build .brpatched/.brcached, run POC filter -> binradar.env
just br             # run BinRadar directly (or `just binradar` via Docker)
# Variants: `just br-all` (all survivors), `just br-fo` (fuzzer-only, less strict)
```

#### Batch cohort (`benchmarks/loftix`)
```sh
cd benchmarks/loftix
just build-all
just run taosc workdir exp.list 1      # taosc uses multiple cores per subject
just run setup workdir exp.list 20     # build artifacts + POC behavioral filter
just run br-fo workdir exp.list 20     # local runner (or `binradar-fo` for Docker)

# Collect verification results into benchmarks/loftix/logs/
uv run binradar-collect-results binradar --exp exp.list --workdir workdir \
  --run-prefix br-fo --format tsv
```

---

## CLI Commands

All implementations live in the `binradar` package; root `*.py` scripts are thin
wrappers with identical behavior. From another directory, use `uv run --project /path/to/binradar <cmd>`.

| Command | Purpose |
|---|---|
| `binradar` (`binradar.py`) | Run verification (`PROBE` -> `FUZZOLIC`/`DIRECTED`/`FUZZER`/`BINRADAR` + streaming `MINIMIZER`/`VERIFIER` -> `FINAL`) or corpus generation (`--generate-concrete`, `--generate-binradar`). |
| `binradar-setup` (`binradar-setup.py`) | Classify patch family, build `.brpatched`/`.brcached` + E9 metadata, run POC behavioral filter, write `binradar.env`. |
| `binradar-select-patch` (`binradar-select-patch.py`) | Synthesizer-independent Single-first selector: consumes `taosc-init` + `br-gen-con` and publishes fresh `*-patch` with schema-5 `patch-selection.json`. |
| `binradar-plan-observations` (`binradar-plan-observations.py`) | Offline fault-to-patch tracer analysis producing `observation-plan.json` (registers, globals, deref chains, heap metadata). |
| `binradar-collect-results` (`binradar-collect-results.py`) | Aggregate `binradar` or external-fuzzer (`sdfuzz`) evaluation runs across `exp.list` (`log`/`csv`/`tsv`). |
| `binradar-evaluation` (`binradar-evaluation.py`) | Evaluate filtered patches against an external fuzzer's `queue/` and `crashes/`. |
| `binradar-test` (`binradar-test.py`) | Run QASAN baseline sanity checks (`qasan` subcommand) across `exp.list`. |
| `binradar-evidence-to-text` | Render structured SBSV verification evidence as human-readable text. |
| `osprey-evaluation` | Experimental in-process OSPREY type-analysis evaluation. |

### Output directories
- By default, `binradar` writes numbered runs to `<workdir>/out/<run-prefix>-<run-id:05d>` and logs history in `<workdir>/out/progress.sbsv`.
- Passing `-o DIR` / `--output DIR` writes directly into `DIR` (**replacing** any existing directory at `DIR`; stop processes using it first). Final verdicts are recorded in `<run_dir>/final.sbsv`.
- Execution options: `--timeout SECONDS` (default `7200` per producer; `0` is unlimited), `--seq` (run producer phases sequentially), `--run-single-phase <phase>`, `--target-patches all`.
- MINIMIZER, VERIFIER and BINRADAR deadlines retain acknowledged observations and mark FINAL `wall-time-reached=true`. FUZZOLIC, DIRECTED and FUZZER search budgets emit phase-local progress markers only; AFL++ normally runs until its budget expires. A cutoff before BINRADAR's first commit preserves concrete verifier results with BINRADAR coverage `unavailable`; shutdown-only frames never count. Concurrent BINRADAR runs finish under their own deadline, not a separate timer after concrete verification finishes.

---

## Subject Configuration

Each benchmark subject provides a `config.env` (paths relative to the subject directory):

```sh
POC_INPUT="input/poc/nullderef"
POC_DIR="input/poc"
BINARY="nm"
TEST_CMD="-l @@"        # @@ is replaced with the input file path
GUIX_SPEC="binutils@2.29"   # optional; omit if <BINARY> is provided directly
```

`binradar-setup` reads `config.env` together with Taosc artifacts and generates
`<workdir>/binradar.env` (patch location, patch counts, family type, and E9 runtime metadata).

---

## Repository Layout

- `binradar/` — Python orchestrator, verifier, setup, Single-first selector, observation planner, and result collectors. Import via `from binradar import ...` (do not put `binradar/` on `PYTHONPATH`).
- `resources/patches/` — Shared native patch runtime sources (`brpatch.c`, `brpatch-cached.c`, `br-observation.h`), independent of benchmark cohorts.
- `tracer/` — Modified QEMU 4.1.1 with symbolic execution, snapshot/forkserver, memcheck/provenance, observation analysis, and in-process OSPREY.
- `solver/` — Path-constraint solver producing concrete test cases for `fuzzolic` and `directed`.
- `LibAFL/` — `qemu_stacktrace` (concrete probe/minimizer/verifier) and `qemu_targeted_simple` (targeted coverage fuzzer).
- `utils/taosc-llm/` — Prepared-evidence ERM predicate synthesizer (`no-llm`, `llm`, `manual`) and experiment runner (see [`utils/taosc-llm/README.md`](utils/taosc-llm/README.md)).
