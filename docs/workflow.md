# From a known failure to a selected patch

Suppose a file reproduces a failure in a library, but the application can
recover by taking an error edge at the caller. The **fault** tells you what
must stop happening. The **site** is where a guard can run. The **destination**
is where execution continues if the guard fires. These are three different
identities. A correct guard paired with the wrong destination can still crash.

This is the current Single-first workflow. The [standalone guard language](gpe.md)
does not change the commands or the accepted workdir formats.

## Choose the stage by the evidence you have

| Starting point | Next operation | What you get |
|---|---|---|
| Original binary, invocation and representative failing input | `taosc-init` | Original image and traces, `patch-location`, ordered `destinations`, `weakness`, `patch-format` |
| Original and site, no patch yet | `binradar-setup --generate-concrete` then `binradar --generate-concrete` | Original-only corpus and its execution identity |
| Complete init and a matching corpus | `binradar-select-patch` | New selection workdir with `patch-selection.json` |
| Selected fixed patch (Single) | Check the selected artifact against state mutations | Mutation result for that fixed artifact, not FINAL |
| Selected expression family (ERM) | Optionally [plan observations](observations.md), then [synthesize](synthesis.md) | Candidate, not a verification result |
| Workdir with supported candidate artifacts or sources | [Ordinary setup](patch-formats.md) and `binradar` | Verification evidence and [FINAL report](verdicts.md) |

A classic workdir that already contains candidates can go directly to ordinary
setup. An ERM **selection** without a candidate cannot. Native programs run
with the caller's permissions; a separate working directory is not a sandbox.

## Prepare and select

Use a matching concrete QEMU and `libqasan.so` throughout init, collection,
selection, SYSTEM evaluation and FINAL. Set `BINRADAR_QASAN_QEMU` before launching
BinRadar to select another engine; its runtime is resolved beside the real
executable or under that prefix's `lib/afl/`. Rewritten E9 artifacts require
`--e9-original-entrypoint` to preserve their authenticated original entrypoint.
An older engine lacking that option fails explicitly, rather than dropping it
or treating missing outcomes as normal. Changing engine/runtime bytes requires
fresh init and producer evidence, not relabelled historical workdirs.

From the repository root after init, set `SUBJECT` to the directory containing
`config.env`, `INIT` to the init workdir and `RUN` to a **new, unused** output
path. Keep the original, invocation and representative bytes fixed.

```sh
uv run binradar-setup --generate-concrete -c "$SUBJECT" -w "$INIT"
uv run binradar --generate-concrete -w "$INIT" --output "$RUN"
uv run binradar-select-patch --subject "$SUBJECT" --workdir "$INIT" --concrete-run "$RUN"
```

`--output` on `binradar` **replaces** an existing directory. Omit it to allocate
a numbered run and pass that exact directory to the selector. The selector
publishes to `INIT-patch` by default and refuses an existing destination unless
`--overwrite` is requested. Do not replace a corpus still referenced by a
selection. To audit a saved selection without executing a guest:

```sh
uv run binradar-select-patch --strict-verify --workdir "${INIT}-patch"
```

This audits sources, hashes and recorded evidence. It does not independently
verify the repair. Ordinary reload checks local structure and required artifacts
without rehashing the entire source corpus.

## What counts as an input?

The original-only producer uses `BINARY`, `TEST_CMD`, `POC_INPUT`, `POC_DIR`
and `patch-location`. It splits the argument template before substituting `@@`.
It does not need a destination, predicate or patched executable. It writes
`generate-concrete.env`, not the ordinary `binradar.env`.

After the original probe, three producers normally run concurrently while the
minimizer consumes published inputs. `--seq` runs the producers sequentially
before minimization. The main CLI's `-t` budget defaults to 7,200 seconds per
producer; `0` means unlimited, **not** skip. This is a search budget, not a
minimum required corpus size or an end-to-end deadline.

The minimizer gives the representative input priority, deduplicates by SHA-256
and retains usable executions that **hit the site**. It does not shrink inputs
or deduplicate equivalent program states. Look for:

- `original-identity.json`: binary, original digest, invocation, site and
  representative input identity.
- `minimizer.sbsv`: original baseline, one `original-result` per retained input
  and a `done` or graceful `wall-time-reached` terminal marker.
- `minimized/`: the retained input bytes. A manifest without its files, a
  changed digest or an interrupted log without a terminal marker is not a
  completed run.
- `concrete-watermark.json`: on new runs, the published committed prefix.
  It binds the execution identity, run ID, committed count, log byte offset
  and prefix digest. The first representative commit is published immediately;
  later commits are batched at 16 inputs or five seconds, and at closure.
  An unchanged prefix is not rewritten as a heartbeat.
- `concrete-producer.json`: startup/termination diagnostics before the first
  watermark. A failed or cancelled PROBE stops a waiting streaming planner
  without waiting for its full timeout. This file is not input evidence or a
  substitute for a completed manifest.

### Planning while collection continues

The independent [observation planner](observations.md#plan-from-a-live-concrete-run)
can consume committed prefixes with `--stream`. It does not read unpublished
rows, partial lines or orphan files. A snapshot pins an exact boundary and case
IDs; later inputs do not change the planning sample. Diagnostic-only try/skip
logging does not advance an active watermark. A later input commit authenticates
all intervening prefix bytes; closure and identity invalidation publish immediately.

A producer failure leaves the last committed prefix explicitly partial. Identity
invalidation makes it unusable. A restarted consumer can restore its pinned
cursor; rerunning the producer creates a new run identity, not a continuation
of the old stream. Do not replace a live producer's output. New native streams
also bind the concrete engine/runtime and execution settings. Incremental reads
validate new inputs rather than repeatedly rehashing the corpus. Completed-run
loading parses the log once, including watermark verification. Cursor recovery
ignores metadata-only permission/link changes and rechecks content only when an
input's recorded file version changed. Ordinary metadata checks are not a
continuous audit of already consumed bytes. Missing or unusable representative
inputs retain their specific diagnostic instead of a generic watermark mismatch.
Read-only local stage evidence may use symlinks; the resolved file must still have
valid content and matching artifact identity. Missing, malformed or changing
evidence remains an operational failure.

The selector and existing synthesis runner still require completed evidence.
A watermark is not a completion marker, and interrupted historical runs without
one do not become streaming inputs. Early planning does not start synthesis or
change candidate verification.

The representative must be present with a consistent, valid concrete crash.
Its fault identity defines the target class, not the address of the patch or
an arbitrary first crash. A successful producer exit does not guarantee this
requirement: the representative may never have reached the site.

## What the selector decides

The selector first reobserves original target cases. **At least one target
must reproduce at the site**, even for ERM preparation. It preserves the
producer's labels: a replay that drifts does not turn a target into a normal.
It considers the full corpus, not the observation planner's limited sample.

| Original class | Required result in a fixed trial |
|---|---|
| Same target fault | Acknowledged normal outcome **and** an observed repair branch |
| Normal control | Acknowledged normal outcome and no repair branch on any hit |
| Different crash | Diagnostic only; neither proof of repair nor a veto |

A known rejection wins. A timeout, drift or missed site remains a gap, not a
pass. A fixed trial needs at least one observed repair. Per-case gaps can
coexist with an accepted trial; exhausting the shared evaluation deadline on
required cases cannot establish one. An early rejection can leave later cases
unexecuted. Inspect the evidence counts, not just the selected family.

**Zero normal controls is allowed**, reported as `no-normal-controls`. It
establishes nothing about normal behavior. For example, an unconditional jump
can appear to fix the only target while skipping useful work on every normal
visit. Keep known normal counterexamples and independent functional tests.
A non-crashing exit alone does not establish correct output.

### Why another destination may not help

- A complete all-zero target vector or a proved normal activation is a
  property of the fixed guard up to the first transfer. A new destination
  cannot change that first decision. Stop trying this guard at the site.
- If the guard fired but execution still crashed, another permitted recovery
  edge can matter. A build failure or missing vector proves neither case.
- For ERM fallback, prefer an upstream destination with observed target repair,
  no rejected target and no observed other crash on required cases. Otherwise
  prefer the first without such an other crash, then the first upstream choice.
  A destination of zero selects an exit action, not a disabled guard.

The current selector tries supported fixed templates first. If none qualifies,
CWE-805 uses allocation-aware ERM; other supported inputs use generic ERM.
A failed fixed trial does not preclude synthesis. A fresh schema-5 selection
records `target-normal-v2`, `normal_controls` and `verified=false`. Historical
schema-4 ERM evidence retains its own policy; old Singles require reselection.

Implementation: [selector](../binradar/patch_selection.py), [init adapter](../binradar/taosc_adapter.py),
[producer orchestration](../binradar/cli.py), [minimizer](../binradar/binradar_minimizer.py).
