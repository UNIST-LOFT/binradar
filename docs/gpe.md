# General Patch Expression (GPE/1)

A guard answers one question at each execution of a patch site: **should the
program take the error edge now?** The answer is Boolean. The host, not the
expression, decides where that edge leads.

**Status: opt-in native generation and capture/replay, not a workflow cutover.**
`binradar-setup --generate-gpe` builds a selectable `.brgpatched` for one frozen
site plan and action. The separate [capture/replay interface](#capture-and-replay)
uses BRGC/1 and matched GPE peers. [Ordinary setup](patch-formats.md),
[selection](workflow.md), [BRCH](capture.md), [resident replay](replay.md) and
[synthesis](synthesis.md) keep their existing interfaces. Do not put GPE bytes
into legacy artifacts. The [integration requirements](#6-cutover-and-acceptance)
remain separate gates; execution and vector agreement are not verification.

## Compile a guard

In a development checkout containing `binradar/general_patch.py`, try this
from the project root. It compiles an example without running a guest:

```python
from binradar.general_patch import Operand, Plan, compile_patch, render_plan

# At this example site operand 0 is the low four bytes of rcx (register 2).
plan = Plan(operands=(Operand("reg", width=4, index=2),))
statement = "if (op[0] == 0) goto error_handling;"
program = compile_patch(statement, plan)
assert program.hex() == "475045012005000200"
include = render_plan(statement, plan)
```

If `rcx` contains `0x100000000`, the low four bytes are zero even though the
full register is not. `op[0]` tests the operand actually declared by the host.
Changing its recipe changes the meaning of the same descriptor. A plan that
does not declare operand 0 rejects the statement even on a dead branch.

Read the [candidate examples](#candidate-cookbook) for source-level usage,
the [grammar](#2-source-language) for types, the [site inputs](#3-frozen-site-inputs)
for memory semantics, and the [binary form](#4-canonical-executable-expression)
for interoperability.

## Build a native generation

Use an existing init workdir and its matching original-only concrete run. Keep
source/input trees unchanged and choose a separate generation output directory.
This requires the checkout's runtime sources and E9 toolchain. Existing
`E9TOOL`, `E9COMPILE` and `E9PATCH` overrides apply; otherwise setup uses its
usual Guix resolution. Native sources are not bundled in the Python wheel.

```sh
uv run binradar-setup --generate-gpe \
  -w "$INIT" --concrete-run "$RUN" --output "$GENERATION"
```

The default plan offers supported instruction inputs and no additional `obs[]`
slots. `--observation-plan PLAN` imports frozen observations; `--stack-size N`
declares the `stack(off,n)` byte extent (default 0). The init workdir's
`stack-size` file is not imported. Observation stack-root probes keep their
existing `max(N, 4096)` extent, independently of `stack(off,n)`; a root needing
more than 4 KiB requires an explicit sufficient `--stack-size`. An imported
observation plan does not automatically enlarge it. The [subject coordinator](coordinator.md)
builds with zero raw extent and uses [selected stack values](observations.md#stack-values-in-gpe)
through `obs[]`. A direct RSP-relative scalar within the discovery window does
not need allocator tracking. A failed probe channel makes the input unavailable
in both standalone and recorded execution; it is not a negative `valid()` test.
For manual `stack(off,n)` access, build with an
explicit `--stack-size N` and supply that generation. Recording then copies
all N bytes on every captured hit, even for neutral guards. The coordinator
also selects providers from the weakness, including PLT heap bounds **and
projection** for fresh CWE-805 generations; these defaults do not change this
direct builder command.

`--registers-only` requests only raw GPRs. All options in the GPE argument group
require `--generate-gpe`; other setup modes reject them instead of ignoring
them, including explicitly supplied zero-valued options. No candidate search,
producer replay or whole-corpus audit runs during setup.

`--destination HEX` chooses one edge from the init `destinations` file; the
first entry is the default and zero means exit 128 **only when the guard fires**.
An invalid site/action or failed build cannot publish a usable generation.
`--overwrite` replaces an inactive output explicitly; active writers and input
trees remain protected.

The output contains `generation.json`, one `.brgpatched`, its exact E9 metadata
and observation binding. `generation.json` records `e9.num_traps` from the
built artifact. Fresh QASAN-bound builds reject remaining B0 traps, whose loader
seccomp support is unavailable in the current QEMU engines. With the PLT provider,
setup may prune only exact trapped optional indirect returns and rebuild, for at
most three pruning rounds. The patch site, allocator entries, direct allocator
returns, supplied trace returns and active observation returns are never pruned.
The final hooks, return-table contents, guest execution identity and BRGC runtime
manifest are bound together. Native-only builds may retain traps with a warning;
zero traps alone is **not** GPE QEMU/tracer admission. Historical manifests without
this diagnostic field remain readable; absence is not a zero-trap certification.

The generation ID binds original/run identity, site, plan, action, actual
artifact, tools, provider scopes and execution policy. A recognized init `weakness`
is saved as a fixed-template hint, not as a runtime family or permission to use
an unplanned provider. The Python builder and loader expose the same JSON field types.
Appending concrete cases does not change it. Fresh lifetime-enabled, `CWE-416`
or `CWE-805` generations, and any generation whose producer records
`execution.oracle=qasan-main-v2`, additionally record `qasan_system`: the immutable
original source and QASAN engine/library digests from the producer (or locally
resolved peers for historical producers). Producer engine hashes alone are not
a QASAN oracle marker. Warming and synthesis use these peers for both neutral
and candidate SYSTEM execution; missing/changed peers are unavailable, with no
native fallback. This does not enlarge any provider's allocator scope.
Historical generations without this field keep their native oracle; rebuild into
a fresh directory for QASAN SYSTEM evidence. Changing a plan, action or provider
requires a new build. `--execution-policy FILE` accepts a validated run-owned
execution-policy receipt. Only case timeout, memory, mount layout, capture bound
and lifetime source enter the saved `execution_policy` and native identity;
planner/warm clocks and origins do not. Omitting it preserves historical
policy-free generation identity. Guest launchers nevertheless use the fixed
UTF-8 locale; the [evidence context version](incremental-evidence.md#what-is-fixed)
separates new outcomes from earlier ASCII execution without invalidating the
generation artifact. Load once and compile selections against that frozen plan:

```python
from pathlib import Path
from binradar.gpe_generation import load_generation

generation = load_generation(Path("generation"), Path("concrete-run"))
selection = generation.selection(1, "if (rcx == 0) goto error_handling;")
# Pass selection as environment variables when launching generation.artifact.
```

A generation defaults to neutral ID 0. Every positive ID requires its explicit
GPE descriptor, including ID 1; missing selection never means a neutral
candidate. This differs from a standalone plugin embedding an ID-1 program.
Changing a candidate does not rebuild or rehash the artifact on each selection.
`verified=false` remains unchanged. Rebuild a generation to pick up runtime
fixes; saved artifacts and captures keep their original identities and are not
relabelled by a source update.

### Provider choices and limits

| Option | Offered capability and scope |
|---|---|
| `--heap plt` | Whole-access bounds over the main-image libc PLT live table |
| `--heap ring` | Bounds from the supplied allocator trace ring; not lifetime history |
| `--projection` | Ordered allocation projection using the selected provider (PLT by default) |
| `--lifetime` | Offer freed-access/range facts from the selected lifetime source |
| `--lifetime-source plt` | Requested-byte main-image PLT tracking; the direct-builder default |
| `--lifetime-source qasan` | Engine-owned `0xfd` freed-shadow facts, including observed interposed DSO/aligned allocation routes; requires rebuilt QASAN peers |
| `--permissions` | Current native Linux permissions or versioned, bound guest mapping queries on compatible tracer/QASAN peers; no writes to guest bytes |
| `--quarantine-bytes N` | Optional delayed free at a proved supported entry; requires lifetime tracking |

`--heap ring --lifetime --lifetime-source qasan` combines trace-scoped spatial
bounds/projection with independent engine lifetime queries. The ring supplies
no free history; `--heap ring --lifetime` with the default PLT lifetime source
remains invalid. PLT bounds may likewise be combined with QASAN lifetime.
Missing spatial routes remove bounds/projection only, preserving available
shadow facts and approved wrapper ranges. The mixed capture binding remains
provider 3; generation metadata separately records the spatial provider scope.
CWE-416 fixed templates accept explicit provider 3 for direct accesses and
complete proved wrapper ranges, independently of the spatial provider.

Missing capabilities are reported as gaps, not invented facts. Unrelated scalar
guards remain eligible. Fresh manifests record `requested_inputs`, proved
`hookable_routes`, `unavailable_coverage` and `providers.allocator_availability`.
The Python `fresh_generation_fallback(generation, source)` API returns a new
`Inputs` choice only for recorded allocator unavailability, never an arbitrary
build failure. Build it into a fresh output and retain the original gap. A
complete supported trace can supply ring-scoped bounds only when its primary
call proves the matching versioned libc allocator ABI; arbitrary same-name or
wrapper ABIs remain `unproved-trace-allocator-abi` gaps. A ring cannot replace
PLT free history. Otherwise the fallback omits unavailable local allocator
capabilities while preserving independent permissions, observations and QASAN
lifetime facts. Static, musl, unversioned and unobserved DSO/custom allocator
routes are not silently promoted to proved main-image libc coverage.
Proven libc PLT entries are retained even when other allocator-named entries
cannot be proved; excluded entries remain scope gaps.
A release whose old extent is unknown makes lifetime queries unavailable, not
independent heap bounds or projection. Full live-table loss still invalidates
those capabilities. A repeated release of an already retired known object does
not invent an extent or newly lose lifetime history, with or without quarantine;
the guest allocator still determines the outcome of an actual double free.
Supported fixed-width memory accesses include ordinary AVX `vmov` forms,
SSE arithmetic/comparison operands and x87 scalar loads, stores and arithmetic.
Masked/broadcast or otherwise unsupported semantics remain explicit site gaps.
`movs`/`stos`, including `rep`, use runtime ranges from the original index
registers, address size, count and direction flag. Descending ranges include
whole elements; zero iterations are empty. Address/count overflow or a wrap
splitting an access into disjoint ranges is explicitly unavailable, never a
fabricated contiguous span. No BRGC/BRGM layout change is needed.

Proved versioned libc `memcpy`/`memmove`, `memset`, `read` and `write` calls
also offer requested-byte `mem[]` ranges with their actual read/write direction.
Copy guards cover source and destination together. For I/O these are requested
bounds, not a claim that a short operation transferred every byte. These recipes
do not establish allocator visibility inside libc or another DSO.

Unsupported memory operands never become synthetic zero-width accesses.
`op[]` follows E9 operand ordinals; `mem[]` separately names actual supported
memory accesses. Memory scalar values use the fault-contained
probe, not an eagerly dereferenced E9 argument. Declared stack/observation limits
and contradictory provider requests still need to be valid.

These artifacts target **Linux AMD64, one guest thread**. Neutral and active
candidates use the same frozen provider and allocator policy. The PLT source
remains standalone-capable and scoped to proved main-image `malloc`, `calloc`,
`realloc`, `free` entries and supported libc aliases. Its `free_alignment=1`
tracks requested bytes; optional GPE quarantine remains off unless requested.
Do not round those extents to 16 or infer DSO/aligned-allocation coverage.

The QASAN lifetime source queries the engine's actual freed shadow without
reading guest payload bytes or installing main-image allocator return hooks for
lifetime alone. Only `0xfd` counts: redzone and user poison are not freed facts.
The engine's padded free extent is queried directly, not reconstructed from a
requested size. Reuse/unpoison clears the corresponding answer. Coverage includes
calls from DSOs that reach libqasan's interposed allocator APIs, but not hidden or
custom allocator lifetimes the runtime did not observe. It cannot distinguish a
stale pointer from a new allocation at the same reused address.

This source requires the rebuilt concrete QASAN engine or QASAN-enabled native
FUNCTION tracer and their bound `libqasan.so`. It is **not a standalone native
lifetime guard**. Unsupported engines return unavailable; there is no silent PLT
fallback. `--quarantine-bytes` configures only the PLT source and cannot override
the QASAN runtime's own bounded quarantine. Engine/library identities bind that
policy. Switching source or rebuilding either peer requires fresh generations
and observations, not relabelled captures. Automatic CWE-416 generation and
explicit builder `--lifetime` retain the standalone-capable PLT default. Build
with `--lifetime --lifetime-source qasan`, then supply that frozen `--generation`
and its `--concrete-run` to the coordinator to opt into the shadow source.
Campaign/coordinator `--lifetime-source qasan` explicitly selects this builder
for applicable CWE-416 actions; automatic/direct lifetime remains PLT by default.
A supplied generation must agree with the selection. Merely choosing QASAN as
SYSTEM or FINAL oracle does not select shadow lifetime. For permission plans,
use a rebuilt tracer that passes the guest mapping selection through to the
instrumented program in resident mode. A standalone version query alone does
not establish that the resident used the selected provider.

Before broader rollout, count original QASAN targets, provider-trackable targets,
exact neutral reproductions, guard activations, post-action normal completions,
normal-input activations/preservation, and exclusions (reuse, unobserved events,
site misses and evidence gaps) separately. Controlled runtime and orchestration
checks do not establish these cohort denominators or equal-budget performance.
GPR-only plans need no allocator hooks, projection or guest memory probes.
Provider reads occur only when demanded unless capture is enabled.

No legacy `binradar.env` or BRCH manifest is produced. New generations include
`gpe-runtime.brgm` and a BRGC execution binding. Historical native-only generations
remain loadable for native selection; rebuild them before using BRGC/replay.
Do not run a GPE generation through the ordinary verifier merely because it
contains E9 or observation sidecars. Synthesis and FINAL are separate integrations.

## Capture and replay

Use the same generation for the guest, Python and a rebuilt native tracer.
BRGC provider `3` denotes the engine-owned QASAN lifetime source; alignment,
local lifetime capacity and local quarantine fields are zero. Existing provider
IDs and record layouts are unchanged; old readers that do not know provider `3`
reject it. Its read-only Linux query uses syscall `0xa2a5`: operation `1` returns
ABI version `1`; operation `2` returns `1` when QASAN registration is supported
and enabled. Neither version nor registration capability proves activation:
any nonempty query requires runtime readiness after the matching preloaded
`libqasan.so` initializes. Operation `0` takes an address and byte length,
returning clear/freed/overflow/unavailable as `0/1/2/3`. Empty ranges are clear;
nonempty queries before readiness are unavailable, never inferred clear. The
query does not dereference the queried memory, and unsupported native kernels
remain unavailable rather than becoming an alternative provider.
The opt-in formats are separate from BRCH, GPH and the legacy SBSV manifest:

| Format | Contract |
|---|---|
| GPE/1 program | 5–4096 raw bytes; the descriptor contains NUL bytes and is never a C string |
| BRGM/1 runtime manifest | 16-byte header (`BRGM`, version, total bytes, candidate count), 256-byte binding, 2200-byte plan, then `(uint32 ID, uint32 length, descriptor)` entries; ID 0 is implicit neutral |
| BRGC/1 capture | 256-byte binding, then length-delimited pre-action hits; a zero-length marker or partial record makes the capture incomplete |
| Selector v1 | Four little-endian uint32 fields: ID, publication iteration, descriptor length and capacity, followed by raw bytes; publish the nonzero iteration last |
| Native negotiation | GPE ordinary `0x41464C0C`, resident `0x41464C10`; rebuild the tracer before starting a resident, since earlier resident peers are rejected |

All integers are little-endian. The capture binding records version/header/frame
sizes, site, action, provider/alignment/capacity/quarantine policy, plan and
observation digests, and execution-build identity. The generation manifest binds
the resulting artifact separately; an executable cannot contain its own digest.
Each hit starts with six uint32 fields: total record bytes, actual selected ID,
iteration, branch, sparse projection count and reserved zero. The plan-sized
frame is followed by ordered `(uint32 index, uint64 begin, uint64 end)` entries.
Restore omitted projection slots at their original indices and visit 255 down
to 0. Lifetime facts use two bits per approved query, low bits first: clear,
freed, visited semantic trap, or unavailable. Neutral capture collects the same
planned facts as a candidate. Decision-only execution remains demand-driven.

`binradar.gpe_capture` provides `decode_manifest`, `read_capture`,
`decode_program` and `evaluate_program`. Readers reject foreign bindings and
malformed descriptors; they never reinterpret GPH/BRCH as BRGC. Structural EOF
is not execution completion. Outcome reuse also requires an independent complete
branch channel, exact recorded-program reproduction, and an equal **entire
ordered vector**. Zero-hit reuse needs the binding plus independent no-hit
completion. Malformed captures and runtime failures remain gaps even when execution completes.
A byte or 65,536-hit scalar cap does not erase a completed exact direct SYSTEM
execution's independently complete branch vector and outcome. Its recorded prefix
must remain valid and agree with that actual descriptor and vector. Such results
carry `reason=scalar-capture-truncated`; they cannot predict another descriptor
or supply full-vector reuse, and neutral warming still requires full capture.
`[gpe-error]` and `[gpe-capture-error]` invalidate evidence; exit 125 by itself
does not, because a program may legitimately return that value.

### Native case evaluation

The host API evaluates an explicit input against an explicit oracle; it is not
candidate search or independent repair verification. Native exit/signal oracles
execute directly. `system_oracle(generation, Oracle(...))` selects the frozen
QASAN normal-completion oracle for a QASAN-bound generation, as warming and
synthesis do; both neutral and divergent executions then use QASAN. A `pass`
means agreement with that oracle only. For an explicit native comparison:

```python
from pathlib import Path
from binradar.gpe_evaluation import Evaluator, Oracle
from binradar.gpe_generation import load_generation

engine = Evaluator(load_generation(Path("generation"), Path("concrete-run")))
try:
    case = engine.system_case(Path("input"), oracle=Oracle("normal", 0), timeout=60)
    neutral = engine.selection("if (false) goto error_handling;", id=0)
    recorded = engine.evaluate(case, neutral)
    proposal = engine.selection("if (rax == 0) goto error_handling;")
    result = engine.evaluate(case, proposal, evidence=recorded.recording)
finally:
    engine.close()
```

A divergent system case executes the **same admitted artifact directly**, with
its frozen invocation and a private working directory/input copy. Every SYSTEM
input uses the frozen representative PoC's safe suffix, not its queue filename,
matching preflight and native FINAL. Keep the
generation immutable while an evaluator uses it; do not concurrently overwrite
it. Execution checks its admitted file version without copying or rehashing the
binary per case. `Case` retains an input path and digest, not the payload.
Admission hashes that input once; execution checks the bytes while streaming
them into its private input, without a second file read. Same-size writes can
share a filesystem timestamp, so input identity cannot rely on `stat` alone.
This trades per-execution input hashing for bounded memory; cached/offline
comparisons do not reread inputs. Identical restored bytes remain usable, changed
or missing bytes are unavailable rather than a new case under an old identity.
`execute=False` forbids fallback.
At first divergence, discard the old suffix; a later predicted trap cannot
reject the candidate. An authenticated trap at a still-shared hit, or an actual
observed trap despite a later capture/outcome gap, does reject it. Candidate IDs
are labels, not cache keys. SYSTEM and FUNCTION case identities treat equivalent
integer and floating-point timeouts as the same limit, while preserving fractional
seconds. The evaluator admits artifacts/inputs once and caches
programs, decoded captures, comparisons and SYSTEM results under one estimated
byte budget (`Evaluator(..., cache_bytes=64 * 1024 * 1024)` by default). Decoded
projections retain packed sparse slots, with their actual storage charged rather
than expanding each hit into 256 Python slots. Ordered evaluation still visits
implicit empty slots and preserves their short-circuit and trap behavior. Set it
to zero to disable retention. Oversized evidence remains usable for the current
comparison; eviction can cost another decode or execution. The budget is not a
process RSS limit and does not cover results kept by the caller. Execution gaps
remain retryable. An optional `execution_deadline` caps native SYSTEM waits by
an absolute monotonic time; the case's immutable timeout/oracle identity does not
change. A deadline stop is unavailable evidence, never an inferred outcome.
A native execution that already completed keeps its result if host decoding crosses
the deadline; capture validation still applies. The warm coordinator can shorten
that watchdog at drain, interruption or error, and joins workers/reaps owned
executions before closing the pool or publishing a terminal result. Queued work
cancelled before execution remains `unstarted-at-cutoff`, not an execution failure. No Python source hashing or
corpus scan is needed. Private directories and process cleanup are not a sandbox.

### Opt-in resident command

Build the checkout's `tracer/build/x86_64-linux-user/qemu-x86_64` with the matching
GPE peer, then run the separate resident entry point:

```sh
uv run python -m binradar.gpe_replay \
  --generation "$GENERATION" --source "$INIT" --concrete-run "$RUN" \
  --output "$RESIDENT" --timeout 7200 --child-timeout 60
```

The matching concrete probe supplies the containing-function entrypoint.
`--entrypoint HEX` can instead supply a known original executable boundary.
`--attempts N` bounds generation attempts (0 uses the finite queue/deadline).
`--timeout` must be finite and nonnegative; 0 disables the overall deadline.
A failed baseline and a later resource failure have distinct diagnostics; the
latter names the failed attempt and native stop reason.
`--child-timeout` sets only the mutation child budget. `--execution-policy FILE`
loads a frozen run-owned receipt, including the separate replay child timeout,
no-observation limit and QEMU random seed. Omitted mutation budgets use that
receipt's value; replay is not silently reset to the mutation budget. The separate
baseline allowance, adaptive mutation scaling and native phase limits still apply. Set `BINRADAR_REPLAY_STRICT_AUDIT=1` to opt into the stricter external-state
checks. The resident generates `plt_info.txt` from the matching original using
BinRadar's model tools (`objdump`, `nm`, `ldd`); failure stops startup. These
tracer models are independent of any allocator facts offered to GPE guards.

`--mount-namespace` opts into a proven private Linux mount view (default off,
including recipe `TAOSC_LLM_MOUNT_NAMESPACE=0`). A fresh single-threaded worker
owns writable scratch and normally binds it at `/mnt`; a workspace or control
path under `/mnt` instead selects the first nonoverlapping existing mountpoint
from `/media` and `/srv`. Executable, input, cwd and `PWD` remain coherent with
the recorded guest layout, while logs, sockets, locks and evidence keep host paths. Input bytes
and output visibility are checked before launch. Denied namespaces fail
explicitly, never fall back to unstable paths. The parent/coordinator is not
remounted. SYSTEM evaluation reuses a single-threaded resident per calling
thread, with no per-case Python startup or idle memory-monitor polling. Each
execution forks a child with its own mount namespace, so case mounts disappear
when that child exits rather than accumulating in the resident. Memory monitoring
runs only while a guest is active. Cancellation kills and reaps owned guests;
`Evaluator.close()` and `GpeQasan.close()` release residents, are idempotent and
permanently stop admission. Owners must call them in `finally` after their work,
including failed verification. The view is not a sandbox and does not make
evidence from different runs equal.

`--capture-max-bytes N` carries the validated `BRCACHE_MAX_CAPTURE_BYTES` policy
into guest `BRCACHE_MAX_BYTES` (1–67108864; default 8388608). BRGC budgets count
hit-record bytes, excluding the 256-byte binding; the native reader separately
allows its 64 MiB ceiling plus binding/incomplete-marker overhead. Host cache
capacity and guest hit-count limits are independent. Byte or hit exhaustion
makes the capture incomplete; a neutral prefix cannot certify a complete run.
When omitted, replay layout/capture use the generation's explicit execution
identity if present, otherwise the documented defaults. Malformed saved policies
are errors, not an instruction to restore defaults. A literal warm timeout of
zero disables only the soft warm-admission cap; nonzero values that underflow
are invalid. The Concrete child timeout cap is an integer from 1 through
2147483647 seconds. Legacy FINAL verification infers the saved coordinator's
source before resolving subject settings; explicit verification overrides still
win and are recorded separately from synthesis.

`--overwrite` replaces an inactive output, not input trees or an active GPE
generation or resident writer. This path owns its scratch input/output, native
parent and `replay.sock`; `gpe-run.json` records the model digest, effective
limits, audit setting, execution identity and `verified=false`. It retains the
single native execution owner and [bounded interleaving](replay.md): committed
retained cases become replayable during generation. GPE endpoints additionally
accept `{"op":"stop-generation"}`: finish the baseline/current complete native
attempt, then FINISH and transition to READY while retaining the replay parent.
This idempotent collection-close request does not cancel an active attempt or
change ordinary non-GPE endpoints. `gpe-run.json` remains a generation-closure
record; streaming replay availability comes from status, not that file.

Use `binradar.gpe_replay.GPEReplayClient(endpoint, generation)` for status and
evaluation. The socket has the ordinary request shape, but its `predicate` is
a **full GPE statement**, never an inverted legacy safe predicate:

```json
{"op":"evaluate","patches":[{"id":1,"predicate":"if (rax == 0) goto error_handling;"}],"mutation_ids":[2]}
```

Status binds the generation, BRGC/selector versions, resident instance and
native execution identity. `client.status(compact=True)` refreshes live inventory
deltas without returning a copied full ID list; `client.inventory()` returns
the admitted immutable prefix without another request. `ready_only=True` retains
its separate wait-until-READY inventory behavior.
Evaluation requires distinct retained cases; zero
retained mutations are zero coverage. FINISH closes even an empty inventory at
READY before a context caller enters the service loop; FINAL reports this domain
unavailable, not an invalid resident state. The tracer first authenticates the actual
recorded program and independent vector, then either reuses it or executes the
candidate on that same retained parent. Returned capture metadata preserves the
actual descriptor/selector, including neutral representatives. Repeating a
vector-equivalent request does not change its representative or turn it into an
exact-descriptor match. A cached same-path trap returns `source=cache`,
`outcome=unavailable`, `reason=predicate-trap` and no outcome-reusable capture,
including on repeated requests. An actual trap remains rejection evidence even
if the capture budget ran out before that hit. On a failed or timed-out GPE
execution, `prefix_fired: true` records an independently observed action before
the gap. The resident does not attach a reusable capture to this response.
Absence of that field does not prove inactivity. A partial BRGC can likewise
show positive actual activity, never a complete hit count or a passing outcome.

The shared selector emits a BRGC binding only at the first hit. Clean patch-zero
site misses do not provide reusable empty captures: a completed baseline can
still supply its own outcome, and a missed mutation counts as `no-observation`,
not a bad child exit. Malformed or truncated evidence is not a clean miss.

`Evaluator.function_case(endpoint, mutation_id, oracle=Oracle("resident-normal",
None))` pins that resident and mutation. Function results expose actual
representative metadata in `resident_capture`; they never invent a selector
iteration or restore a process from BRGC. Divergence without the matching live
parent remains unavailable. For many cases, use
`engine.evaluate_functions(cases, proposal)` to submit bounded batches and get
results in the original case order. Repeated mutation IDs can have distinct
oracles. An empty scope is not an evaluation. The client admits a committed
inventory prefix once, even while generation is active. Every batch pins
`execution_sha256` and `inventory_revision` and requires a matching complete
terminal. Omitting `mutation_ids` selects that whole prefix without uploading an
ID list. Explicit subsets must belong to it. `inventory(refresh=True)` checks
only appended IDs and the cumulative prefix digest. Previously returned inventories
remain immutable. `status()` returns the full list; `status(ready_only=True)`
omits IDs until READY even after a prefix is pinned. At READY the client checks
the missing suffix and returns the full list in that same poll.
`function_case` refreshes only for an ID beyond the last
published attempt in a growing inventory, never for a hole or after closure. Failed requests
invalidate the evaluator's client admission, so subsequent new cases can bind
a restarted resident. After a known restart at the same endpoint, use
`function_case(..., refresh=True)` once to re-admit without waiting for a failed
batch; later cases reuse that inventory. Socket inode/timestamps alone cannot
identify a new parent. Existing cases retain their original resident/execution
identities and cannot silently move to the new parent.

Native `/proc/self/maps` permission plans are not admitted by this tracer: it
needs an actual guest-mapping provider. Artifacts with E9 B0 loader traps also
remain unsupported. Other scalar/observation/scoped allocator capabilities need
no such restriction. A missing target oracle, timeout, counterfactual inference
from incomplete capture or unretained case never becomes a successful repair. The opt-in
[subject coordinator](coordinator.md) still imports FUNCTION evidence from a
closed generation record; the live replay interface does not change that import
contract or ordinary campaign entry points. Provider coverage, campaign adoption
and independent FINAL remain separate gates.

## Incremental evidence pools

The separate [incremental evidence interface](incremental-evidence.md) warms
committed cases, imports retained FUNCTION evidence, seals immutable epochs and
reuses case evaluations across growing scopes. It consumes this generation's
existing capture/replay contract; it does not switch ordinary synthesis or FINAL.
[Fixed-first synthesis and publication](gpe-synthesis.md) use the evaluated
artifact plus its direct selector without rebuilding.

## Standalone implementation

The plugin is `resources/patches/br_general_patch.c`; the freed-range index
is `resources/patches/br-lifetime.h`. These are development sources, not
prerequisites for using the ordinary CLI.

- Emit `br_general_plan.inc` from `render_plan` and supply a matching
  `brobs_plan.inc` from the [observation plan compiler](../binradar/observation_plan.py).
  Bind `TAOSC_DEST` in original-image coordinates. The embedded program is ID 1.
- A register-only callback uses `dest(state)`. For one memory access use
  `dest_mem(state,&mem[0],mem[0].size,mem[0].access)`; `dest_mem2` takes two
  such triples. Supplying an address does not supply allocation history.
  Standalone local lifetime checks require matching allocation and release
  instrumentation. Explicit QASAN lifetime queries instead require the active
  bound engine/library and no local lifetime hooks.
- `PATCH_ID=0` selects the neutral control. For an alternative positive ID,
  provide `TAOSC_PRED` as lowercase descriptor hex. The reserved selector ID
  `123456` uses a shared-memory header of four little-endian uint32 fields:
  ID, iteration, byte length and capacity, followed by raw program bytes.
  Publish a nonzero iteration last. Iteration zero means unpublished.
- If used, `PATCH_FD` and `PATCH_CACHED_FD` must be distinct open descriptors
  above 2. A plugin error (`[gpe-error]`, exit 125) is neither a semantic trap
  nor a successful repair.
- `Plan` declares operand recipes (up to eight), memory ordinals (up to two), heap/permission/lifetime masks, projection, stack bytes, observation count and signedness, and up to 64 explicit range pairs. `compile_patch(statement, plan)` returns binary GPE/1; `render_plan(statement, plan)` produces `br_general_plan.inc` with the same embedded candidate, no pointer relocations. The separate `brobs_plan.inc` must agree. See [standalone implementation](#standalone-implementation).
- A single guest thread owns the hit, provider caches and PLT frame stack. Use the main-image PLT entry/return hooks for full live-table checks and projection. `GPE_TRACE_RING` plus the actual `BRPATCH_ALLOC_*` define selects trace-only spatial bounds instead; it cannot supply local UAF history. It may coexist with independent engine queries under `GPE_LIFETIME_QASAN=1`, never with local PLT lifetime tracking. `access_denied` reads current Linux `/proc/self/maps` on demand without writing guest bytes. Do not enable it on engines that cannot supply the actual guest mapping or authorize this operation. A memory operand value or stack scalar uses the private probe, not a load from an unchecked guest pointer.
- The PLT provider observes known `malloc`/`calloc`/`realloc` returns and `free` entries, assumes Linux/glibc zero-size realloc semantics, and maintains a separate ordered index of marked byte ranges. `GPE_FREE_ALIGNMENT=1` uses requested bytes; only set e.g. `16` with allocator backing and alignment evidence. `gpe_release(base,n)` and `gpe_replace(base,n)` accept exact provider extents, including backing/redzone replacements. `gpe_lost()` invalidates missing history. The index holds up to 65,536 disjoint runs by default; capacity loss is sticky, never eviction. Main PLT monitoring is not automatic process-wide interposition. The host must establish hook coverage; missing DSO-internal events cannot be detected from a table lookup.
- Optional `GPE_QUARANTINE_BYTES` uses `gpe_quarantine(&rdi)` **instead of** the kind-3 callback at one proved `free` entry. It retires the original block, passing NULL or the oldest delayed block to that call. The FIFO has `GPE_QUARANTINE_SLOTS` entries (default 4096); zero-size, oversized and multiple-eviction requests bypass delay. No forced drain at shutdown. This changes allocator reuse and memory cost, does not intercept `realloc`'s internal physical release, and is **not** a claim of matching QASAN's quarantine. Keep it identical for neutral and candidate trials.
- Without `GPE_BRGC`, standalone `PATCH_CACHED_FD` writes **GPH/1**, never BRCH or BRGC. The native generation builder explicitly enables `GPE_BRGC`. The fixed binding includes input-plan and observation digests, site, action, provider and capacity policy. Each record has byte length, actual ID/iteration/branch, count, reserved zero, a plan-sized frame and sparse ordered clamp entries. Zero record length invalidates the prefix. `gpe_replay` is the C frozen-input evaluator in the same translation unit; it does not restore a process, authenticate artifacts or transfer outcomes. The caller must bind actual program, artifact, execution and case independently. No existing verifier or resident peer is a GPH consumer.
- The standalone tests in `tests/test_general_patch_runtime.py` build the plugin directly and exercise synthetic lifetime histories, replay and a controlled native/QASAN fixture. They are not general UAF parity, functional repair or FINAL evidence.

## One site, one guard, one action

One site, one Boolean guard, one host-bound error action. The **only** patch form is:

```c
if (expr) goto error_handling;
```

`true` means **take the error edge now**. `false` means execute the original instruction. The expression describes the failure, not a condition for continuing. Source, model prompt, search, filter, guest, offline evaluator, replay and published artifact all use this polarity. No implicit `!`, `== 0`, inverted labels or family-specific reduction at the root. In particular, never branch on the truthiness of a numeric evaluator return code: `2` is a trap, not `true`.

**Single is a candidate origin, not a runtime kind.** A fixed template, a manual edit and a synthesized guard with the same typed tree have the same meaning. ERM searches over these trees. A site can mix scalar, memory and allocation tests in one guard. The origin still matters for trial order, provenance and acceptance policy; it cannot change evaluation.

### Candidate cookbook

Each row is a complete GPE/1 statement. Names in the first column are explanatory, not parser modes. Inputs refer to the **patched instruction**, not necessarily the crashing instruction.

| Intent | Statement |
|---|---|
| Neutral control | `if (false) goto error_handling;` |
| Fixed assertion / CWE-617 | `if (true) goto error_handling;` |
| Fixed zero divisor / CWE-369 | `if (op[0] == 0) goto error_handling;` |
| Fixed use-after-free / CWE-416, direct load or store | `if (freed(mem[0])) goto error_handling;` |
| Copy from or to freed storage, SysV AMD64 `memcpy` / `memmove` call site | `if (freed_range(rsi, rdx) \|\| freed_range(rdi, rdx)) goto error_handling;` |
| One-byte use through a pointer argument | `if (freed_range(rdi, 1)) goto error_handling;` |
| Fixed tracked allocation violation / CWE-805 | `if (heap_oob(mem[0])) goto error_handling;` |
| Fixed mapping permission violation / CWE-823 | `if (access_denied(mem[0])) goto error_handling;` |
| Negative signed result or zero count | `if (i64(rax) < 0 \|\| rcx == 0) goto error_handling;` |
| Observed unsigned capacity smaller than requested length | `if (valid(obs[0]) && rdx > obs[0]) goto error_handling;` |
| No projected object contains the pointer | `if (none(c, fits(c, rdi, 1))) goto error_handling;` |
| No one projected object covers the whole nonempty copy | `if (rdx != 0 && none(c, fits(c, rdi, rdx))) goto error_handling;` |
| Pointer and strict scaled length must match the same object | `if (none(c, fits(c, rdi, 1) && checked_mul(4, rcx) < c.end - c.begin)) goto error_handling;` |
| Overflow itself is a reason to repair | `if (mul_overflow(4, rcx) \|\| 4 * rcx > rdx) goto error_handling;` |
| Refine a fixed guard with a scalar condition | `if (rdx != 0 && heap_oob(mem[0])) goto error_handling;` |

`none` asks for **zero witnesses**. It is not a rewrite of each leaf into a branch. [Freed storage](#freed-storage-and-cwe-416), allocation bounds and mapping permissions are independent facts. A freed allocation can remain mapped; a live object can be too small. None of these tests is the negation of observation validity. Plans using only register arithmetic pay for none of these capabilities.

## 1. Execution contract

- Bind the original image and instruction, the frozen input plan and exactly one destination before testing. `error_handling` is a reserved token, not a writable label or address. A nonzero destination is an admitted original-image recovery edge with the actual load bias applied once. Destination zero binds the label to a stub that exits 128; it is not a null jump or disabled patch.
- Evaluate on the pre-instruction state of **each** hit. Log the selected ID, branch and iteration, and record pre-action evidence when enabled, before transferring control. A taken edge skips the original instruction. No guest-state assignments, arbitrary calls, allocations, loops, pointer dereferences, other labels, alternate actions or candidate-managed history.
- ID 0 is the neutral control and always evaluates to `false`. A missing/invalid candidate is never ID 0. An unpublished selector is not a hit of the neutral candidate. IDs, iteration, labels, outcomes, corpus class and hit number are not expression inputs.

| Result | Branch | Guest action | Evidence |
|---|---:|---|---|
| `false` | 0 | Original instruction | No activation |
| `true` | 1 | Transfer to `error_handling` | Activation, **not** proof of repair |
| Visited expression trap | 2 | No transfer; retain original flow | Reject a complete candidate on authenticated trap evidence, even if other hits fired |
| Malformed program, missing capability, broken probe, corrupt or incomplete evidence | — | Reject before use or report execution/capture failure | Never synthesize a 0, 1 or 2; no inference or positive admission from the gap |

The last row is not a fourth Boolean. A capture writer failure invalidates that capture, not a decision already computed. A provider failure that prevents a decision must be reported independently of the guest outcome. A recorded semantic trap remains a rejection even when subsequent outcome evidence is unavailable.

## 2. Source language

The interchange text is one statement, not arbitrary C. Parse the entire input with a closed grammar. The wrapper is fixed; a structured tool may supply just the `expr` subtree to the same compiler. Persist and display the full statement. Never parse a second, “safe predicate” dialect.

```ebnf
patch    = "if" "(" expr ")" "goto" "error_handling" ";" EOF ;
expr     = prefix { binary prefix } ;                       (* precedence below *)
prefix   = ("!" | "~") prefix | "(" expr ")" | atom ;
atom     = "true" | "false" | ["-"] number | "READ" | "WRITE" | gpr
         | scalar | memory "." ("addr" | "size" | "access")
         | ("valid" | "invalid") "(" scalar ")"
         | ("heap_oob" | "access_denied" | "freed") "(" memory ")"
         | "freed_range" "(" range_base "," range_size ")"
         | ("i64" | "u64") "(" expr ")" | "sext" "(" expr "," index ")"
         | arith2 "(" expr "," expr ")"
         | ("any" | "none") "(" "c" "," expr ")"
         | "c" "." ("begin" | "end") | "fits" "(" "c" "," expr "," expr ")" ;
scalar   = ("op" | "obs") "[" index "]" | "stack" "(" index "," index ")" ;
memory   = "mem" "[" index "]" ;
range_base = gpr | scalar | memory "." "addr" ;
range_size = gpr | scalar | memory "." "size" | number ;
arith2   = "checked_add" | "checked_sub" | "checked_mul"
         | "add_overflow" | "sub_overflow" | "mul_overflow" ;
binary   = "*" | "/" | "%" | "+" | "-" | "<<" | ">>" | "<" | "<=" | ">" | ">="
         | "==" | "!=" | "&" | "^" | "|" | "&&" | "||" ;
```

ASCII, case-sensitive, longest token first. Only spaces, tabs, CR and LF separate tokens; no comments, escapes, macros or identifiers beyond the grammar. `index` is unsigned decimal; `number` is decimal or `0x` followed by hex digits. Leading zeroes never mean octal. A minus in operand position is part of a negative integer literal only. All indices, scalar type widths and stack offsets are compile-time constants. Access byte counts can be dynamic. `gpr` is one of the following names, in encoding order starting at 0:

```text
rax rbx rcx rdx rsi rdi rsp rbp r8 r9 r10 r11 r12 r13 r14 r15
```

Tightest to loosest: atoms/calls; prefix `! ~`; `* / %`; `+ -`; `<< >>`; `< <= > >=`; `== !=`; `&`; `^`; `|`; `&&`; `||`. Prefix associates right, binary operators left. Parenthesize bit tests, e.g. `(mem[0].access & WRITE) != 0`. The root must be `bool`. Bare `rax`, `1`, a memory handle or a clamp is not a guard.

### Types and evaluation order

- Only `bool`, `u64` and `i64` are values. `mem[i]` and bound `c` are syntactic handles, not addresses that can be passed around. No implicit truthiness, pointer conversions, mixed signed/unsigned operations or width promotions.
- A nonnegative literal adopts the type of its numeric peer in a same-type binary operation or two-argument arithmetic call; otherwise it is `u64`. Two nonnegative literals default to `u64`. A negative literal is `i64`. Parentheses do not affect typing. Check range **before** encoding, including `-9223372036854775808`. `i64(x)` and `u64(x)` reinterpret the same 64 bits; `sext(x,b)` sign-extends the low `b` bits of a `u64` to `i64`, `1 <= b <= 64`.
- `== !=` take equal types; ordering takes like-typed integers. All comparisons produce `bool`. `!` is explicit Boolean complement only. `&&` and `||` require Booleans and short-circuit left to right. Evaluate all other arguments left to right, stopping immediately at the first visited trap. No action on a skipped subtree, even if it would trap.
- `+ - *` wrap modulo 2^64. `& | ^ ~` operate on bits. The result keeps the operand type. `<< >>` take a `u64` count; left shifts discard high bits, right shifts sign-fill only for `i64`. Counts ≥64 return zero except arithmetic right shift of a negative value, which returns −1. No host-language undefined shifts or signed overflow.
- `/ %` use integer quotient truncated toward zero and remainder `a - quotient*b`. Zero divisor and signed `INT64_MIN / -1` **or** `% -1` trap. `checked_add/sub/mul` trap on mathematical overflow of the operand type. `add/sub/mul_overflow` return a Boolean instead; they do not swallow traps in their operands. A failing arithmetic check must use the latter if it should fire the patch.

Validate **both** sides and all bound inputs before execution, including statically dead branches. For a declared but unavailable observation, `valid(obs[0]) && obs[0] == 0` is false; reversing the operands traps. For an undeclared `obs[0]`, both programs are invalid. No global Boolean normalization, operand sorting or eager common-subexpression evaluation.

## 3. Frozen site inputs

The host compiles an immutable site plan. Expressions can combine what that plan declares, never request new hooks or guest reads. A plan records the original instruction identity, operand numbering/widths, stack extent, observation definitions, allocator view, lifetime provider and approved range queries, and permission provider. Capability absence rejects **that proposal**, not the site or unrelated candidates. Upstream weakness labels are proposal hints, not proof that a capability exists.

| Term | Type | Meaning at this hit |
|---|---|---|
| GPR | `u64` | Raw pre-instruction bits |
| `op[i]` | `u64` | E9 operand ordinal, not memory ordinal. Actual scalar bit pattern at decoded width, zero-extended; includes register slices and supported memory values |
| `mem[i].addr` | `u64` | Effective address supplied by E9, including displacement, indexing, wrapping and RIP/RSP adjustment |
| `mem[i].size` | `u64` | Actual access width in **bytes**, not register width or element count |
| `mem[i].access` | `u64` | Normalized flags `READ=1`, `WRITE=2`, read-modify-write = 3 |
| `freed(mem[i])` | `bool` | The referenced read/write touches storage currently marked freed; no payload load |
| `freed_range(a,n)` | `bool` | The plan-bound `u64` address and `u64` byte count describe a range touching freed storage |
| `stack(off,n)` | `u64` | Little-endian scalar of `n` bytes at pre-hit `rsp + off`, zero-extended. `off` is a **byte** offset |
| `obs[i]` | `u64` or `i64` | Frozen observation, zero- or sign-extended as declared. Register, global, bounded dereference chain or heap metadata |
| `valid(x)`, `invalid(x)` | `bool` | Recorded scalar status is `OK`, or is a known non-OK data status, respectively. Neither consumes its value |

`op` and stack scalar loads support 1, 2, 4 or 8 bytes. Segment-dependent, multi-access or variable-size instructions need an exact provider for the referenced operand; never substitute `rax`, a base register, or a synthetic zero-width `mem[0]` for a missing operand. A direct jump with no memory operand makes memory templates inapplicable. An **existing** zero-width access is a distinct, non-firing case. A divisor test is not a test for every cause of a divide exception.

Read memory-valued operands and stack cells only through the bound, fault-contained collector. Do not pass an eagerly dereferenced memory operand to an E9 callback just because some candidate may need it. Check `off <= extent` and `n <= extent - off`, including skipped leaves. A scalar has `OK` or a recorded data reason (`NULL`, `UNMAPPED`, `FREED`, `OOB`); non-OK payload bits are zero for storage only. Consuming such a value traps. Lost instrumentation, an invalid channel, an unsupported request or absent bytes in a capture are **not** data reasons. `invalid(x)` cannot turn them into a repair.

The [observation plan](observations.md) remains host-owned. `valid` does not establish initialization, object lifetime beyond the tracked scope, or write permission. No `load(expr)`, model-chosen syscall, raw guest pointer lookup on the host or arbitrary heap query.

### Tracked allocation violation

`heap_oob(mem[i])` is a planned Boolean fact for that exact access. Let `a` be its address and `n` its byte width. Zero width returns false without a lookup. Otherwise return true **iff no one tracked object** contains the whole interval. For each object the positive witness is:

```text
begin <= a && a < end && n <= end - a
```

Compare unsigned endpoints, subtract only after the bounds checks, and never form `a + n`. Equality at the upper boundary is allowed. Two adjacent objects cannot jointly witness one access. With overlaps, **any** containing object with enough room suffices, not just the exact-base or first lookup. A healthy table with no witness is a violation relative to that table; a lost tracker is unavailable, not an empty table.

The plan binds the actual provider: full live PLT table, including free/realloc lifetime changes, or the traced allocation ring where that is the available tracking scope. These are not interchangeable execution identities. A ring miss does not prove a violation in the entire process. Do not substitute the bounded projection below, or `obj_remaining` of one chosen object. Example: in `[100,116)`, `a=114,n=4` fails although the pointer is inside and `4 <= 16`.

### Freed storage and CWE-416

**Target:** catch the address-based heap use-after-free (UAF) that the pinned [QASAN allocator and shadow checker](concrete-oracle.md) can observe, **before** the offending instruction or call. This is a condition on a selected access, not a process-wide sanitizer. The default standalone PLT patch must work without QEMU, `libqasan.so`, a QASAN shadow address or a crash log; QASAN is its differential oracle, not its expression input. The explicitly selected QASAN lifetime provider is a separate engine-dependent capability: it queries current freed shadow through the bound engine with matching `libqasan.so` actively preloaded. It is not a standalone deployment or a fallback for unsupported engines.

#### Query semantics

Let `F` be the set of guest byte addresses whose **current** lifetime mark is freed. For a known nonempty access, the test is existential: **any byte** in the requested range intersects `F`. Do not test just the base, endpoints or containing object. Do not read the bytes to test them.

```text
freed(mem[i])     = false if the operand has no READ or WRITE bit
                    otherwise query(mem[i].addr, mem[i].size)
freed_range(a,n)  = query(a,n)

query(a,n):
    if n == 0:                 return false
    if n - 1 > UINT64_MAX - a: trap
    last = a + (n - 1)
    return F intersects [a,last]
```

Evaluate declared scalar arguments left to right under the ordinary trap rules. Zero count needs no lifetime lookup; `UINT64_MAX,1` is representable, `UINT64_MAX,2` is not. Overflow does not prove UAF. A healthy, complete provider returns false for never-freed storage, including unpoisoned stack or global bytes. A lost event stream, unknown required lifetime or unavailable provider is **not** a negative answer. An out-of-bounds access or an inaccessible page alone is not freed storage. A mixed span can satisfy multiple bad-event predicates; this does not change the oracle's first reported fault type.

The site plan enumerates each permitted query by operand ordinal or the exact ordered pair of typed argument sources, with site, ABI, callee contract and access direction. Check this allowlist even on a dead RHS. No arbitrary addresses, synthesized range arithmetic, clamp-relative queries or nested probes. A declared scalar used as a base must supply the pointer **value**, not the result of reading through it. A scalar `FREED` status may refer to an earlier hop and `invalid` covers several reasons; neither substitutes for this query.

- Direct access: use the actual effective address and byte width for each relevant read, write or read-modify-write operand. No eager load through the suspect pointer, not even to form a guard argument.
- At a proved call boundary use [wrapper ranges](concrete-oracle.md), not the call instruction's memory operand. On SysV AMD64, `memcpy`/`memmove` check `(rsi,rdx)` then `(rdi,rdx)`, `memset` checks `(rdi,rdx)`, and `read`/`write` check `(rsi,rdx)` in their respective directions. Short-circuit in access order. A one-byte query covers one byte only. For a data-dependent string scan, instrument the actual access or bind a proven pre-access range; never call `strlen` on a suspect pointer to obtain a length. An unresolved range is a coverage gap.

#### Lifetime provider

The plan binds the allocator domains, hook routes, target ABI, poison alignment and granularity, quarantine/reuse policy, capacity limits and provider version. Initialize before relevant allocations; update at **lifetime events**, even when the guard is disabled, skipped or neutral. Keep the state coherent with guest snapshot/restore and private to the execution. A decision uses one consistent generation; do not reuse cached hits or misses after a lifetime change. For the local PLT source, the guard's hooks maintain this state. For the QASAN source, the bound engine/library maintains shadow and quarantine; the guard reads current freed facts rather than duplicating that event stream in a local index. Spatial PLT or ring hooks in a mixed plan do not supply its lifetime facts.

| Observed event | Required transition |
|---|---|
| Successful allocation | Record the actual returned base and requested size. Clear prior freed marks exactly where the new lifetime unpoisons or replaces shadow. Split overlapping retired intervals; preserve uncovered fragments. Failed allocation creates no object. |
| `free(p)` | A confirmed release marks the old allocation freed immediately, including while quarantined. `free(NULL)` is a no-op. Invalid/interior free, double free and unknown size do not create a new guessed extent. |
| `realloc(p,n)` | Commit the observed result. Move: retire old, install new. In-place: update bounds; a removed tail is not automatically freed poison. Positive-size failure keeps the old lifetime. For zero size use the actual allocator's release contract, not `NULL` alone. An unresolved return is not evidence of free. |
| Quarantine drain or metadata pressure | Returning a block to the backend does not by itself clear freed poison. Never evict a still-relevant mark and answer false. Loss of required state makes dependent queries unavailable. |
| Reuse or other shadow replacement | Latest state wins per byte/granule. Fresh live data, redzones and other poison are not `FREED`. A stale pointer into newly live storage is indistinguishable from the new pointer by address alone, as in QASAN. Pointer provenance is not required. |

For the QASAN target, reproduce `ASAN_HEAP_FREED` (`0xfd`), **not** “any poison”. One shadow byte describes eight guest bytes. The [reference free path](../utils/binradar-aflplusplus/qemu_mode/libqasan/malloc.c) rounds a nonzero requested size up to the target allocator alignment before poisoning; match the actual affected granules, including padding. Allocation unpoisons the backing chunk and reinstalls redzones. Track these overwrites, not just the new requested payload. Never round a native extent into another live object by assumption. A requested-size-only tracker has narrower semantics and cannot certify this profile.

A standalone implementation can use a sparse freed-granule bitmap with nonempty-block summaries or an ordered disjoint-interval index. Query by range, without walking every object or allocating on a hit. For `[lo,hi)` in the index the overlap test is `lo <= last && a < hi`. Cache only under a lifetime generation. A 256-clamp projection, the live table's complement, or an evictable retired-object cache cannot implement `F`.

#### What qualifies as QASAN-level coverage

1. Observe every relevant lifetime transition in the claimed domain, including allocator wrappers and DSO-internal routes intercepted by the reference. Cover `malloc`, `calloc`, `realloc`, `free` and aligned allocation variants, with the actual returned pointer for out-parameter APIs. Main-image PLT hooks alone do not establish this. Bind any exclusions and retain uncovered cases in the denominator.
2. Separate **query parity on identical lifetime histories** from **end-to-end coverage**. The latter also requires comparable reuse timing. The standalone allocator integration must delay physical reuse for the claimed quarantine window, or demonstrate matching behavior on the tested histories. A tombstone cannot stop native allocation from reusing an address. Do not assume a 50 MiB FIFO from the reference constant: pin the actual library and measure bypass, release and reuse. Bind quarantine to the neutral and candidate artifacts alike; measure memory and normal-behavior costs.
3. If only a bounded tracking scope is available, label the scope explicitly. Do not present a PLT-only guard, unknown lifetime, earlier reuse, or an unreachable patch site as QASAN parity. Keep unrelated candidates eligible. Neither address-based engine guarantees detection after the same bytes become live again.

### Mapping permission violation

`access_denied(mem[i])` is a separate planned Boolean fact. Zero width or no read/write bits returns false. For a nonempty requested access, an unrepresentable exclusive end (`n > UINT64_MAX - a`) returns true. Otherwise every byte must have **all** requested permissions. A gap or a denied byte returns true. Adjacent compatible mappings may cover the access; a write-only request does not require read permission. Guest peers reject ranges outside the guest address space before looking up page-table entries; the query ABI is unchanged. Updated executable digests distinguish rebuilt peers, and old captures are not relabelled.

The provider must reflect the **current guest** mapping and access mode, not a startup map, host addresses, allocator membership, payload readability or QASAN redzones. Require a non-mutating permission check; no write-back probe on guest bytes. Cache only with an authoritative mapping/permission generation. A provider error is not a denied access. Unsupported mapping semantics or an engine without an authorized provider leave this capability unavailable. Do not broaden the [resident scalar-read capability](observations.md) to implement it.

New permission generations bind `guest-mapping-query-v1` and the actual tracer
and QASAN executable digests, including explicit unavailable peers. Their
read-only syscall `0xa2a6` takes operation/address/length/access: operation 1
returns ABI 1; operation 0 returns allowed/denied/unavailable as 0/1/3. Unknown
operations/access modes are unavailable. It needs no QASAN shadow registration.
Every observation queries current guest mappings, including permission changes,
adjacent mappings and gaps; capture freezes those same Boolean facts for replay.
Guest launchers select `BINRADAR_GPE_MAPPING_PROVIDER=guest-v1`; unsupported
queries never fall back to host `/proc/self/maps`. Direct native execution
retains its native current-map provider. The BRGC record format is unchanged;
the capability and peers enter the execution binding instead.

Old permission artifacts and unavailable/changed guest peers remain explicit
FUNCTION gaps, including independent FINAL. Only plans requiring this capability
are rejected. Scalar work can continue under a separately bound compatible plan;
results/scores do not transfer between those plans. E9 B0 and lifetime-provider
admission limits remain independent. Rebuild both peers and create a fresh
generation; source updates do not relabel stored evidence.

This specifies the supported permission condition, **not** a promise to predict every future SIGSEGV/SIGBUS or reproduce the side effects of a native probe. Mapping races and file/device-specific faults need separate evidence. The existing CWE-823 trial is a differential reference on supported inputs, not a provider that can be reused blindly.

### Ordered allocation predicates

`any(c, P)` and `none(c, P)` bind `c` over the site's ordered **projection**, not the full live table. `P` must be Boolean. `c.begin` and `c.end` are `u64`, usable only in that body. `fits(c,a,n)` takes two `u64` arguments and is true for a nonempty access satisfying the witness above; `n == 0` gives false. A caller testing a variable-length violation guards the zero-length case as in the cookbook. Size-only comparisons use the explicit unsigned span `c.end - c.begin`; require `c.begin < c.end` when an inclusive comparison must exclude empty slots.

- Bind the traced ring or register-first, recent-live projection of 256 slots. Visit raw indices 255 down to 0, including `(0,0)` slots. Sparse transport restores their positions. An empty slot can still visit a scalar guard or trap. A missing projection is not 256 empty slots.
- Evaluate the **whole body on one slot**. First true returns true for `any`, false for `none`; exhaustion returns the opposite. A trap encountered first wins. `none` changes only the two Boolean outcomes, never the trap. No nested quantifiers or unbounded iteration.
- For `[100,115)` and `[200,300)`, `rdi=110,rdx=20`, one interval contains the pointer and the other has sufficient total span. Neither witnesses both tests. Reducing the leaves independently would invent a witness.

Neither `heap_oob` nor the lifetime queries require a projection. For a call-site guard with no memory operand, use declared argument ranges, scalar arguments, observations or the projection; do not attribute a later callee's memory operand to the call site.

## 4. Canonical executable expression

Compile once to a **typed, ordered tree**. The descriptor is a compact serialization, not the hot-path interpreter. One parser/type checker in BinRadar owns source lowering for fixed, manual, LLM and non-LLM proposals. Independent guest and tracer readers validate the descriptor against the frozen plan. There is no family discriminator, source-polarity flag or implicit top-level operation.

### GPE/1 descriptor

Bytes `47 50 45 01` followed by exactly one prefix tree. One byte per tag (hex below); operands follow in source order. `#` marks an immediate, encoded as shortest unsigned LEB128 (at most 64 bits). Signed literals use ZigZag: `2*x` for nonnegative `x`, `-2*x-1` otherwise. Other arguments are subtrees. The binder is implicit in the scope tags; a memory handle encodes only its ordinal. `READ` and `WRITE` lower to unsigned literals. No NUL convention, pointers, text operators, terminator, jumps or trailing bytes.

| Tag(s) | Payload / children in tag order |
|---|---|
| `00 01` | `false`, `true` |
| `02 03` | unsigned `#value`, signed `#zigzag` |
| `04 05 06 07` | GPR `#id`, operand `#i`, observation `#i`, stack `#off #n` |
| `08 09 0a 0b 0c` | `addr`, `size`, `access`, `heap_oob`, `access_denied`, each `#memory_index` |
| `0d 0e 0f` | `c.begin`, `c.end`, `fits(a,n)` |
| `10 11 12 13 14` | `valid(x)`, `invalid(x)`, `i64(x)`, `u64(x)`, `sext` with `#bits` then `x` |
| `15 16` | `!x`, `~x` |
| `17 18` | `freed` with `#memory_index`; `freed_range` with two ordered, plan-approved `u64` source subtrees `(address,byte_count)` |
| `20 21 22 23 24 25` | `== != < <= > >=`, each `(left,right)` |
| `26 27` | `&&` and `\|\|`, each `(left,right)` |
| `28 29 2a 2b 2c 2d 2e 2f` | `+ - * / % << >> &`, each `(left,right)` |
| `30 31` | `^` and bitwise OR, each `(left,right)` |
| `32 33 34` | checked add, sub, mul, each `(left,right)` |
| `35 36 37` | add, sub, mul overflow tests, each `(left,right)` |
| `38 39` | `any(body)`, `none(body)` |

Types follow from tags and plan, never the bits seen on a particular run. Reject unknown tags, nonminimal/overflowing immediates, invalid arity, scope, types, input bounds, root or trailing data. Validate before optimization. Parentheses, whitespace and literal spelling disappear; do not algebraically simplify the identity. Hex examples, **after** the four-byte header:

| Expression | Bytes |
|---|---|
| `false` | `00` |
| `true` | `01` |
| `op[0] == 0` | `20 05 00 02 00` |
| `heap_oob(mem[0])` | `0b 00` |
| `access_denied(mem[0])` | `0c 00` |
| `freed(mem[0])` | `17 00` |
| `freed_range(rdi, 1)` | `18 04 05 02 01` |
| `freed_range(rsi, rdx) \|\| freed_range(rdi, rdx)` | `27 18 04 04 04 03 18 04 05 04 03` |
| `i64(rax) < 0` | `22 12 04 00 03 00` |
| `none(c, fits(c, rdi, 1))` | `39 0f 04 05 02 01` |

Bound the whole statement and descriptor independently to 4096 bytes each, depth to 256 nodes including the root, stack extent to 1 MiB and the existing analysis plan to 64 observation slots of at most four dereference hops. One tag per node bounds storage by the descriptor length. Instruction facts do **not** consume the 64 analysis slots. No nested range scans: evaluation visits at most the outside nodes once plus 256 visits per body node, excluding provider work.

### Execution and cost model

1. Decode once at admission/selection, derive exact dependency masks, maximum stack extent and scope-independent subtrees. Static and cached plugins use the same immutable, index-based execution form. Use relocation-free arrays for E9. No per-hit parsing, heap allocation, string dispatch or whole-tree initialization for a scalar guard.
2. Specialize by **operations**, never by CWE or candidate origin. A fixed zero test can be a single typed comparison. Constant-fold site metadata from an authenticated decode. Lower `&&`/`||` to skip edges. Cache repeated scalar reads, checked arithmetic and provider facts only after first demand in this hit. Never hoist a possible trap out of its guard or loop.
3. In decision-only mode fetch only visited dependencies. No capture sink means no unconditional register/stack copy, projection or observation sweep. Keep positive heap bounds only while their lifetime generation is current; a failed fast check must still search for other witnesses. Adjacent identical projected slots may be skipped **after** the first visit. No reordering across a potential trap.
4. For offline search, compute per-hit truth and trap masks, with false the remainder on complete inputs. For `L && R`, visit `R` only under `true(L)`; for `L || R`, only under `false(L)`. For quantifiers, reduce per-slot body masks in order over still-undecided hits. Share identical ordered subtrees across proposals. Predictions rank work; they do not manufacture executed outcomes.

## 5. Capture, replay and publication

**Freeze facts, not an entire process or a final branch in place of its inputs.** The site plan is the union of capabilities offered to a search, not every capability the language supports. A fixed-only trial may have a smaller plan; changing it creates a new evidence identity. Use a versioned, length-delimited GPE descriptor in the manifest, selector and replay protocol; legacy NUL-terminated descriptors cannot carry these bytes. Where a text field is required, use lowercase hex of the exact bytes and check the decoded size.

| Lifetime | Required information |
|---|---|
| Plan / artifact | Original image, normalized instruction and operand map, constant widths/flags, stack layout, slot definitions, provider scopes and hooks, enabled facts, encoding versions, selected action, artifact and E9 identities |
| Per hit, before action | Ordered branch, required GPRs and stack bytes, dynamic operands/addresses, scalar statuses and values, planned memory Boolean facts, ordered projection only when offered |
| Execution | Actual selector, descriptor, iteration, plan/artifact identity, complete hit order, capture completion and outcome/oracle in their own channels |

Use a plan-indexed layout: constants live once in the plan, pack known Boolean facts into bits, share duplicate input sources, and encode projections sparsely with original indices. Never dump the full live heap or all mappings. For `heap_oob(mem[0])` a frozen violation bit plus its authenticated provider definition suffices to reevaluate that atom; it does **not** authorize another width, address, allocation view or an independent proof of tracker correctness.

For lifetime queries, assign each distinct approved query a stable plan index. Freeze its pre-action result once per hit in plan order, **including on neutral runs**: two bits `00` clear, `01` freed, `10` semantic trap if visited, `11` provider unavailable (incomplete frame, no inference). Pack low bits first with zero padding. Retain dynamic operand values/statuses and bind the exact query definitions, provider scope, hook map and quarantine policy to the plan identity. Do not serialize the shadow or use a final branch bit as a lifetime fact. A skipped `10` is not a trap; a missing fact is not `00`. Offline evaluation can reuse a fact only for the identical query, not a different address source, width or hit. Without recording, evaluate a query only on demand.

- With recording active, gather the plan's inputs once in deterministic order, even for neutral runs. Prefetch only side-effect-free, fault-contained data; recording a non-OK status does not itself evaluate the leaf. If full recording fails, mark incomplete and disable inference from it. Do not make an unvisited expression trap because a collector tried to fill a frame. Preserve actual branch logging when a capture budget is exhausted.
- Host evaluation reads only the authenticated capture. Never re-probe a process, rebuild live state from a projection, or infer permissions from a successful scalar read. An unavailable capability means obtain new execution evidence under a suitable plan or leave a gap. A missing slot is not a zero, and a truncated vector is not a shorter successful run.
- First check the recorded program against **every** hit and the independent branch log. Reuse an outcome only under the same case, oracle, artifact, action, plan and execution policy with an equal complete ordered branch vector. A different branch invalidates the suffix: stop at the first divergence and execute if eligible. A predicted trap beyond divergence is not evidence against that candidate. Preserve the actual representative identity.
- Cache keys bind semantic version, descriptor bytes, plan, action, native artifacts and relevant execution identity, not Python source hashes or local candidate IDs. A search journal may deduplicate descriptors; trial provenance and admission policy remain explicit. Do not infer equivalence across a changed binary, destination or capture plan.

## 6. Cutover and acceptance

Integrating GPE would replace the [current runtime families and evaluator grammars](patch-formats.md), not the upstream labels supplied during [preparation](workflow.md). Today `Single CWE-416` and `ERM CWE-416` are input labels only. At cutover, offer the direct `freed` template for an applicable fixed trial and the declared `freed`/`freed_range` atoms to every proposer, including at proved call sites. Do not infer a lifetime provider from the label or treat UAF as CWE-805. An unavailable or rejected fixed trial still permits ordinary synthesis. Native ANN serialization, arbitrary C, multi-site repair, destination synthesis and guaranteed detection of all memory faults are out of scope.

| Owner | Required change before enabling GPE/1 |
|---|---|
| BinRadar selection, setup and observation planner | Select fixed source templates from applicable sites; build one typed plan and program path. Replace specialized-binary reuse and direct-only dispatch. Keep ordered destination trials and isolated fallback to synthesis. |
| Guest plugins and builder | Replace family evaluators and `jnz`-only actions with the shared evaluator. Generate just the bound E9 inputs/hooks. Use identical instrumentation for metadata and executable, and the evaluated artifact for publication. |
| Tracer, Python mirror and resident replay | Admit the same bytes, type/scope rules, capture layout, selector publication and trap semantics. Coordinate new manifest, capture, selector and replay versions. Fail mixed-peer admission before execution. |
| Manual, Pi and non-LLM synthesis | Use the same compiler, direct failure labels, site capabilities, ordered search and publisher. Remove safe-source inversion from prompts, tools, adapters, feedback and tests. No additional model authority. |
| Workdirs, packages and campaigns | Rebuild native peers together. Regenerate affected selections, plans, artifacts, captures, datasets, journals and caches. Keep historical results separately readable as history; no compatibility parser, implicit polarity conversion or relabelling. |

Keep [Single-first acceptance](workflow.md) independent of expression origin: an observed repair must fire and reach the required normal result; normal controls must remain normal without firing for fixed admission. A normal hit rejects the unconditional assertion template. Preserve gaps, destination-specific failures and the remaining synthesis path. [Known candidate traps](synthesis.md) reject before publication; guarded drafts may still be explored. No search score, equal vector or selected fixed guard establishes FINAL. Keep `verified=false` until independent verification.

### Required conformance evidence

These are acceptance tests for the future implementation, not results.

| Boundary | Required cases and expected behavior |
|---|---|
| Front ends and codec | All cookbook statements and byte vectors round-trip. Every producer emits identical bytes for the same tree. Reject a scalar root, user-chosen label, dead undeclared input, oversized/overlong encoding, invalid scope and nested scan. |
| Decisions | `false/true/trap` → `0/1/2`; only 1 jumps or exits 128, after logging. Cover neutral ID, changing selectors, repeated hits, no-hit, destination zero and early exit. |
| Values | Zero divisor in register slice and memory, nonzero upper register bits, signed minimum, `UINT64_MAX`, shift counts 0/63/64, divide and remainder traps, overflow guard vs checked overflow, exact and one-byte-short stack extents. |
| Memory | Negative displacement, scaled index wrap, RIP-relative and unsupported operands. Width 0, exact final byte, one-past, wrapped access end, overlap, adjacent objects vs adjacent mappings, read/write/RMW, permission change, freed/reallocated objects, >256 live objects and provider failure. |
| Order | Guarded unavailable scalar vs reversed operands, two objects satisfying different leaves, empty slot before a trapping RHS, first witness before a later trap. Compare scalar, optimized and packed search results. |
| Evidence | Static guest, cached guest, native tracer and Python agree hit-for-hit. Reject stale plans, tampered facts, vector mismatch, truncated captures and old peers. Exercise fallback after first divergence and authenticated trap rejection. |
| Cost and utility | On matched sites and inputs compare fixed templates with direct guards, scalar-only, clamp-heavy and mixed searches. Report time/hit, bytes/hit, provider calls, capture truncation, candidates/s, fired targets, normal activations, gaps and held-out outcomes. Require zero unnecessary probes/projections for scalar-only plans. Do not trade away vector parity for throughput. |

### UAF differential gate

Use the [existing QASAN guest](../tests/fixtures/qasan_runtime.c) and [reference checks](../tests/test_qasan_runtime.py) as a starting point, not GPE acceptance. The `uaf` fixture frees the **source** before `memcpy`; check the destination independently. Require the following additional cases:

| Boundary | Expected result |
|---|---|
| Marked `[96,144)` | `(95,1)` clear; `(95,2)`, `(143,1)` and `(90,64)` freed; `(144,1)` and `(108,0)` clear. Interior-only overlap matters. |
| Clear exactly `[112,128)` within that mark | `(112,16)` clear; `(111,2)` and `(127,2)` freed. Full reuse clears the old answer, even for an old pointer. |
| Padded free, alignment 16 | Free a 17-byte payload at 256: `[256,288)` is marked, including byte 287 but not 288. Test the reference profile separately from requested-size-only tracking. |
| Poison identity | Aligned and padded frees, unaligned spans crossing granules, read/write/RMW, redzone-only and user-poison-only controls, mapped freed bytes and mixed faults. Only freed marks count for this atom. |
| Lifetime sequences | `free(NULL)`, aligned allocation, failed/moved/in-place/zero-size realloc, split reuse, pressure beyond retired-cache capacity, quarantine bypass/drain and allocator activity within a DSO. Missing events must not silently produce clear. |
| Evaluation | Direct operand, both copy arms, guarded unavailable argument, zero length, last address, wrap trap, undeclared pair and lost provider. Verify neutral capture, short-circuit, ordered replay, plan mismatch and fork isolation. |

For each reference UAF, pair the original QASAN report with the same input, site, dynamic access and allocation-relative range. Check the unpatched reference, neutral instrumented run and active guard under QASAN. A standalone PLT deployment additionally requires the guard **without** QASAN; this is not a requirement or capability of explicit provider 3. For provider 3, neutral and active execution must use the bound supported engine and actively preloaded matching library, with independent SYSTEM/FUNCTION evidence and unsupported-peer gaps preserved. Require activation before the matched UAF, a normal outcome at the chosen destination and no activation on matched normal controls. Separate missed events, earlier reuse, instrumentation drift, unsupported sites, false fires and fired-but-still-crashing trials. Report total reference UAFs, comparable events, detections and actual repairs separately. Do not claim full coverage with a miss or gap, or count disappearance of the fault under a changed allocator as a repair.

Promote this specification only after cross-engine conformance, supported-provider parity, measured cost and independent acceptance; a language cutover alone closes none of those gates.
