# Mutation execution and resident replay

Concrete cases run a program on saved files. A mutation case instead asks how
that program behaves from a particular state at a function boundary. **A
mutation ID is meaningful only in the run that owns the corresponding state.**
Changing the artifact, site, action, input plan or initial invocation invalidates
that comparison.

## Where execution starts

The analysis tracer is a QEMU fork separate from the [concrete engine](concrete-oracle.md).
The original probe identifies the function owning the patch instruction. In
forkserver mode the parent freezes the process at the **first** visit to that
function's entry, before the patch site. A call at the patch site belongs to
its caller. The count of later patch hits is not a snapshot selector.

1. **Attempt 1** runs the selected instrumented artifact with patch 0 and
   no mutation. The committed observation supplies the mutation reference.
   A preflight or an observation of `.orig` cannot replace it.
2. The parent freezes the baseline observations and builds a finite queue of
   state changes. [Type information](type-inference.md) can inform this step.
   The child validates the complete write set before publishing any changed
   state. A failed attempt is not a successful no-change observation.
3. **Attempts 2 and later** start from the same parent image. For ordinary
   verification each attempt compares the neutral execution with the active
   candidates on the same change. Some candidates may share a representative
   under [full-vector equivalence](capture.md). A representative run, a logical
   attempt and a patch observation are therefore different counts.

A successful baseline is not repeated for every candidate. Mutation children
retain site tracking, memory checks and outcome reporting, but they do not
supply new structural evidence for the baseline model. Only completed attempts
commit evidence. Discarded attempts can leave gaps in the numbering.

## Sparse ELF images and heap startup

E9-instrumented binaries can place executable segments far above their writable
`.data`/`.bss`. The analysis tracer reserves the image address span while loading,
then releases only gaps outside every page-rounded `PT_LOAD` mapping. Those gaps
are available for ordinary `brk()` heap growth. Existing segments, including
no-permission segments, remain mapped; heap growth into an occupied page still
fails rather than overwriting it. Explicit guest-base and reserved-address-space
options retain their mapping policy.

A tracer built before this fix can leave the gaps reserved as `PROT_NONE`, causing
heap growth to fail even with free physical memory. An allocator's fallback to
`mmap()` does not necessarily clear its earlier `ENOMEM`; a later library path
can consequently fail before the snapshot entry. Changing locale alone does not
repair this mapping defect.

Rebuild `tracer/build/x86_64-linux-user/qemu-x86_64` and use the rebuilt executable
for new residents. An already running resident retains its old mappings. Native
binary identities distinguish the new executions; do not relabel saved captures
or merge them into an older execution. This change does not alter the replay,
BRCH or solver protocols, and successful startup is not repair verification.

## Collect neutral cases without verifying a candidate

Use a separate prepared ERM workdir. Its `patch-format`, site, destination,
original, representative input and `stack-size` must already be known. The
stack size is a byte count from 0 through 1 MiB. CWE-805 also requires a
compatible allocator trace. For an optional [observation plan](observations.md),
freeze it **before** building the cache.

```sh
uv run binradar-setup --generate-binradar -c "$SUBJECT" -w "$WORKDIR"
uv run binradar --generate-binradar -w "$WORKDIR"
```

This setup ignores any predicates. It writes `generate-binradar.env` and builds
`.brcached` with an empty `brpatches.sbsv` manifest. A nonempty unsupported
format produces a non-runnable skip configuration, not a new capture. The
neutral build replaces shared cache artifacts: do not interleave it with
ordinary setup or an active verifier in the same directory. Restore candidate
coverage with ordinary setup before verification.

The run probes the original, then executes the neutral cached artifact. It
does not consume the concrete corpus, synthesize a predicate or run FINAL.
`binradar.br` holds committed outcomes. Feedback for mutation attempts pairs
an ordered BRCH stream with an SBSV sidecar for the applied changes. Baseline
attempt 1 emits no mutation pair. Match pairs to commits and the execution
identity; a file left on disk by an interrupted writer is not a commit.

## QASAN-backed FUNCTION replay

GPE generations with the QASAN lifetime provider opt into the analysis tracer's
host-owned QASAN shadow and preload the **same `libqasan.so` content** bound at
generation. The launcher checks that runtime's SHA-256 before starting; a missing,
changed or incompatible preload is unavailable execution, never permission to
fall back to PLT lifetime tracking. Other providers keep their existing policy.
Rebuild `tracer/build/x86_64-linux-user/qemu-x86_64` after upgrading this support,
and restart residents. Execution identities bind the actual native tracer binary,
the guest preload and the QASAN policy; saved residents are not migrated.
The tracer requires an initialization acknowledgment from the verified guest
library, not just the presence of a configured file. If the snapshot precedes
initialization, each forked child must establish readiness before publishing
an outcome. This also applies when the patch site is never reached.

Supported scalar translated accesses are checked before access, and explicit
runtime check requests use the same shadow. Automatic checking honors the
runtime's per-thread disable state; explicit requests do not. Shadow pages and
allocation/free metadata are private to each forked child. This is the existing
single-threaded FUNCTION replay contract, not new concurrent-guest support.
Helper-only and atomic instruction paths are not implied by scalar coverage.
The bound sanitizer image is treated as allocator runtime, so its private
metadata/redzone accesses are not mistaken for application payload violations.
This exemption requires its verified content hash, not a library filename;
explicit shadow checks still apply.

The additive Linux guest syscall `0xa2a5` accepts operation, address and byte
length. Operation 1 returns ABI version 1. Operation 0 returns 0 for a clear or
empty range, 1 only for overlap with freed-heap shadow (`0xfd`), 2 for an
unrepresentable final byte, and 3 when shadow is unavailable for the range.
Operation 2 advertises registration support, not readiness. Before the guest
runtime initializes, a nonempty representable range is unavailable. Redzones and
user poison are not freed storage. Queries never read application bytes; a
missing syscall/old engine is an explicit unavailable provider.

A native shadow violation uses the tracer's existing typed memory-finding and
instruction-admission rules, with fallback addressability evidence rather than a
pointer-provenance claim. An unadmitted shadow violation (for example before
the snapshot entry) refuses execution without inventing an artifact reference;
it does not resume the rejected access. Its identity is resolved independently,
not copied from a concrete QASAN PC. The selected artifact's committed neutral
attempt 1 remains the FUNCTION reference; a concrete original fault cannot replace it. QASAN's
allocator/runtime and scalar-coverage limits still apply; see the independent
[concrete oracle](concrete-oracle.md).

## Keep the snapshot alive

For a new generation run, add `--replay-server` to the second command. The
process retains the snapshot and eligible cases, and exposes `replay.sock` in
that run. Use the endpoint associated with the frozen dataset, not another
live server with a similar name. The endpoint can be a symlink to a short
Unix socket path. Resolve it before connecting if the full path is too long.

The local interface accepts one newline-terminated JSON request per connection.
These are **three separate requests**, with an example generic safe predicate:

```jsonl
{"op":"status"}
{"op":"evaluate","patches":[{"id":1,"predicate":"rax != 0"}]}
{"op":"shutdown"}
```

Each patch has exactly `id` and `predicate`. IDs must be positive and unique
within the request. An optional top-level `mutation_ids` array restricts the
request to distinct retained IDs. The source grammar is that of the running
family. Generic replay takes a **safe** predicate, unlike a generic jump
expression passed to the synthesis API. These ordinary endpoints do not accept
GPE statements. The separate [GPE resident command](gpe.md#opt-in-resident-command)
uses full GPE statements, BRGC captures and distinct native handshakes; it does
not migrate or relabel an existing resident snapshot. Its client can pin a
committed execution across batches. Ordinary requests have no extra identity field
and retain their existing descriptor-alias semantics.
The service validates the whole batch before running any case. One native
execution owner schedules generation and replay; a competing evaluation receives
`busy`. After the baseline, retained mutations can be replayed while generation
continues. Generation yields only after a complete attempt, with its pending plan
and neutral reference preserved. Replay never consumes a generation attempt.

`inventory_revision` identifies an append-only retained prefix (its count, not an
attempt number). An optional evaluation field of that name pins the prefix seen
in status; combine it with explicit `mutation_ids` to select committed cases.
IDs outside that revision are rejected. Without a revision, admission pins the
current prefix and preserves ordinary intersection semantics for selected IDs.
Later retentions cannot enlarge an admitted batch. GPE clients also pin the
execution identity. A pinned terminal echoes its `inventory_revision`. For the whole prefix, omit
`mutation_ids` and send just the revision alongside the patches.

Plain `status` includes the full published ID list. For lightweight polling,
`{"op":"status","ready_only":true}` omits it until `state=ready`, then returns
the complete inventory in that same response. For live updates, use
`{"op":"status","after_revision":32}` instead: `mutation_ids` contains only the
suffix after the echoed count, while `inventory_revision` and `retained_mutations`
remain totals. `inventory_sha256` covers **all** published IDs packed in order as
little-endian uint32 words. An unchanged prefix has an empty suffix. Reject a
changed prefix, future revision or different execution; do not reuse the cursor
across residents. Combine `ready_only` and `after_revision` to receive progress
without IDs while waiting, then just the missing suffix in the READY response.

Under competing work, generation gets up to 16 attempts or 10 seconds from
the first attempt of its turn. Replay gets one batch or 30 seconds, checked at
command boundaries. A slow in-flight child can exceed a turn's target; its
existing watchdog still applies. Validation and cached cases have no separate
command-count limit. The service buffers up to 32 unsent case rows plus the
terminal; a full buffer lets generation advance while the client catches up.
Long batches resume across turns. Even a short batch returns the next turn to
queued generation.
The first retention is published immediately; later publication batches 32 new
retentions or 60 seconds and flushes at generation closure. Status reads only
host-owned data; publication fetches newly retained IDs, not the whole native
inventory. The last CASE and terminal are delivered without waiting for another
generation turn. Disconnect cancels only that evaluation's active CASE. Shutdown
stops admission and drains the execution owner before closing native channels.
An unresponsive owner during generation or FINISH is subject to the same bounded
shutdown as replay. Failure to drain, a failed startup or an unusable baseline is
an error, not a successful shutdown. Cleanup removes the server's own socket and
link even after drain failure. A restarted server owns a new snapshot.

### What `ready` does and does not mean

`status` reports `state`, `generation_stop`, `generation_attempt`,
`remaining_plans`, `replay_available`, `inventory_revision` and the published
`retained_mutations`/`mutation_ids`. `generation_retained_mutations` is the latest
native count, which can lead the published prefix. Read them together:

| Observation | Interpretation |
|---|---|
| `starting`, or `generating` without `replay_available` | No published replay population yet. A null remaining count is unknown, not zero. |
| `generating` with `replay_available` | Committed retained cases can be evaluated without waiting for generation to end. |
| `evaluating` | Generation has closed and one replay batch is admitted. While generation is open, status stays `generating` even during replay. |
| `ready`, `exhausted`, zero remaining | The finite queue was consumed. Inspect how many useful cases were retained. |
| `ready` after a deadline or a representative budget | Generation ended early. Only the retained cases can be replayed. |
| `missing-artifact-oracle` | The baseline supplied no typed target fault. Later mutations cannot create that reference. |
| `unsupported-boundary` | The state required for replay could not be restored safely. |
| `no-observation-limit` | Too many attempts before the first retained case. This does not prove that subsequent cases would miss. |
| `retained_mutations=0` | Zero replay coverage, even when the server is ready. Evaluation cannot pass on an empty list. |

For example, a run can be ready after exhausting ten plans and retaining two.
The status concerns queue ownership; the two retained plans define the replay
population. An outcome row gives the requested patch, mutation, source
(`cache` or `executed`), outcome and reason. The optional capture identifies
the **actual** representative. A missing capture cannot prove inactivity.
`ignored` and `unavailable` both limit coverage. A GPE response may report
`prefix_fired: true` on an executed gap even when `capture` is null; this is
positive activity only, not permission to reuse an outcome. Rebuild the tracer
for the [current GPE handshake](gpe.md#capture-and-replay) before restarting a
GPE resident. Both resident peers require the new interleaving handshake. A disconnected response
without its terminal row is not a completed batch.

The public socket is different from the internal Python/tracer pipe protocol.
The ordinary v6 handshake word is `0x41464C05`; the resident handshake uses
`0x41464C0F`. The ordinary five-word reply contains attempt ID, representative
runs, remaining plans, attempt result and stop reason. Resident commands have
request IDs for matching replies and cancellation. The new INVENTORY command
returns a revision and only IDs appended since the supplied revision. Existing
SUMMARY, LIST and FINISH payloads keep their shapes. Upgrade both peers together;
an unexpected reply or EOF is not a recoverable way to discover the protocol.

## What survives shutdown?

Complete stored captures can still support offline evaluation along the same
branch path. Once a candidate diverges, saved registers, bounds and mutations
cannot restore the process. Without the matching live parent, a divergent
function case is unavailable. A new server is a new execution, not a resumption
of the old snapshot.

A forked image does not freeze time, filesystem contents or all external
state. Ordinary replay protects control descriptors, restricts process creation
and external signals and restores shared input offsets. `BINRADAR_REPLAY_STRICT_AUDIT=1`
opts into extra reproducibility checks. Neither mode is a sandbox or a general
determinism guarantee. Keep ignored cases and exclusions visible when comparing
runs. See [reading a verdict](verdicts.md) for how ordinary verification handles
partial attempts.

Implementation: [orchestration](../binradar/cli.py), [protocol](../binradar/binradar_runtime.py),
[local service](../binradar/binradar_replay.py), [baseline](../binradar/binradar_baseline.py).
