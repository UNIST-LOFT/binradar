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
ready execution across batches. Ordinary requests have no extra identity field
and retain their existing descriptor-alias semantics.
The service validates the whole batch before running any case. Only one
evaluation owns execution; a competing evaluation receives `busy`.

### What `ready` does and does not mean

`status` reports `state`, `generation_stop`, `remaining_plans` and
`retained_mutations`. Read them together:

| Observation | Interpretation |
|---|---|
| `starting` or `generating` | Not ready to evaluate. A null remaining count is unknown, not zero. |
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
GPE resident. Ordinary resident framing is unchanged. A disconnected response
without its terminal row is not a completed batch.

The public socket is different from the internal Python/tracer pipe protocol.
The ordinary v6 handshake word is `0x41464C05`; the resident handshake uses
`0x41464C0B`. The ordinary five-word reply contains attempt ID, representative
runs, remaining plans, attempt result and stop reason. Resident commands have
request IDs for matching replies and cancellation. Upgrade both peers together;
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
