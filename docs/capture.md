# BRCH captures and branch equivalence

A `.brcached` file is a **program**. A `.brch` file records inputs to its
predicate on one execution. Neither a BRCH stream nor a list of changed memory
cells is a restorable process image. Actual re-execution from a snapshot needs
a [live replay server](replay.md).

The opt-in [GPE capture/replay interface](gpe.md#capture-and-replay) uses BRGC/1
and a binary BRGM/1 manifest, not these BRCH layouts. Its readers never reinterpret
historical BRCH or standalone GPH bytes as BRGC.

## When can a candidate reuse an outcome?

The representative runs for real. At each hit, the guest logs the selected ID,
branch and iteration and records the pre-action inputs before any transfer.
Branches are `0` (continue), `1` (repair) and `2` (trap, continue). Hit order,
repetition and length matter.

For one case, artifact, action, plan and execution policy:

1. Validate the entire capture against its identity, selected descriptor and
   independent branch log. Re-evaluating the representative must reproduce the
   recorded decision at **every** hit.
2. Evaluate a new descriptor on those frozen inputs in order. Stop at the
   first different decision. The remaining states belong to a different path.
3. Only a complete equal vector can represent the new candidate's outcome.
   Keep the identity of the actual representative, even if it was neutral.
   A different vector requires execution or an explicit gap.

For example, the representative produced `[0,0,1]`. A candidate predicting
`[0,1,…]` leaves that path at hit two. A predicted trap at hit three is not
observed evidence against it. `[0,1]` and `[0,0,1]` are not equivalent simply
because both fire once. An empty vector needs independent evidence of no hits;
a missing log is not such evidence.

## Bind the descriptor to the artifact

The current `brpatches.sbsv` manifest is version 3. It is not the E9 metadata
file and its version is independent of the capture and outcome formats.
Example with two physical source lines and no observation plan:

```text
[manifest] [version 3] [kind CWE805-erm] [count 2]
[observation] [schema_version 1] [count 0] [plan_crc32 0] [plan_sha256 0000000000000000000000000000000000000000000000000000000000000000]
[predicate] [id 1] [source_line 4] [descriptor c1p0]
[predicate] [id 2] [source_line 9] [descriptor c2s8i16q4]
```

The reader expects ASCII, canonical decimal fields, single spaces, fixed field
order and LF after every row. IDs start at 1 and are consecutive. ID 0 is the
neutral control, not a source row. The family is `generic-erm` or `CWE805-erm`.
Bounds: 64 MiB per file, 4,224 bytes per line including LF, 4,095 bytes per
descriptor and 1,048,576 predicates. The empty table is used explicitly for
patch-zero generation, not as an alternative to a missing candidate table.

Plan count and CRC are framing checks. Bind the full plan digest, original
and executable hashes, artifact-specific `.brobs.json` and `.e9map.json`
separately. A matching CRC or local patch ID is not sufficient.

## Selection and channels

A concrete cached launch parses `TAOSC_PRED` at initialization. The descriptor
`p0` is neutral; a raw `PATCH_ID=0` can accompany an active descriptor. In shared
memory mode (`PATCH_ID=123456`), four 32-bit words hold ID, iteration,
descriptor length and capacity, followed by the NUL-terminated descriptor.
Publication clears the iteration, fills the descriptor and metadata, then
publishes the new nonzero iteration last. An unpublished selector emits
nothing. Keep it stable until the child is reaped. The [GPE/1](gpe.md)
selector uses binary data instead; the protocols are not interchangeable.

| Channel | Contents |
|---|---|
| `PATCH_FD` | Ordered text branch events. `v` is the selector iteration, not the visit number. |
| `PATCH_RLE_FD` | Optional single-execution log of repeated branch runs; read the flushed text prefix first and preserve counts. |
| `PATCH_CACHED_FD` | Binary BRCH input frames. Keep this separate from branch text. |
| `binradar.br` | Committed mutation outcomes and representative groups, not register snapshots. |

Drain active pipes while the guest runs. A pipe read need not end at a record
boundary. Feedback can store compressed `.brch.zlib` files; decompress before
reading frames. Compression does not raise guest capture limits.

## Decode one hit

The current writer emits version 4. Readers also accept dense version 3.
There is no file header, record count or record length. Every hit starts with
this 40-byte little-endian header (`<IIIIQQII` in Python `struct` notation):

| Offset | Bytes | Meaning |
|---:|---:|---|
| 0 | 4 | `BRCH`, integer `0x48435242` |
| 4 | 4 | Version |
| 8 | 4 | Actual selected patch ID |
| 12 | 4 | Branch, 0 through 2 |
| 16 | 8 | Stack byte count `N` |
| 24 | 8 | Flags: truncated 1, CWE-805 2, invalid 4, observations 8 |
| 32 | 4 | Observation count `K`, 0 through 64 |
| 36 | 4 | Plan CRC32 |

Following the header, in order:

1. **CWE-805 only.** V3 stores 256 pairs of uint64 endpoints. V4 stores a
   uint32 count `M` followed by `M` packed `(uint32 index, uint64 begin,
   uint64 end)` records of 20 bytes each. Indices must increase strictly and
   be below 256. Each stored pair has at least one nonzero endpoint. Restore
   omitted indices as `(0,0)`; [evaluation](patch-formats.md) still visits
   slots in descending index order.
2. **Registers.** Sixteen raw uint64 values in the order `rax rbx rcx rdx rsi
   rdi rsp rbp r8 r9 r10 r11 r12 r13 r14 r15`.
3. **Stack.** Exactly `N` bytes beginning at the original `rsp`, up to 1 MiB.
   A stack-rooted observation has a separate read bound; it can exist when
   `N=0`.
4. **Observations.** `K` status bytes padded with zeros to a multiple of eight,
   then `K` uint64 values. `OK=0`, `NULL=1`, `UNMAPPED=2`, `FREED=3`, `OOB=4`.
   Non-OK payloads are zero for storage only. `K=0` has zero CRC and no
   observation flag.

Let `B = 168 + N + align8(K) + 8*K`. A generic record consumes `B` bytes;
CWE-805 consumes `B + 4096` in v3 or `B + 4 + 20*M` in v4. With `N=16`,
`K=2` and one sparse entry, one v4 CWE-805 hit costs 232 bytes. The next hit
can have a different `M`; do not divide file size by a fixed stride.

## When capture fails

The guest defaults to 65,536 hits and 8 MiB of captured bytes. The subject
setting `BRCACHE_MAX_CAPTURE_BYTES` controls the guest byte allowance for
cached runs, not the native reader's independent 64 MiB bound. A truncated or
invalid marker is header-only. A partial record, marker, mismatched branch or
missing channel never licenses reuse of a shortened prefix. Branch logging
can continue after binary capture stops.

Without required feedback, loss of inference can mean executing uncovered
candidates instead. With required mutation feedback, a recognized truncation
or reader overflow after the baseline can discard that entire attempt. Do not
publish earlier representatives from the failed sweep. Baseline failures,
invalid markers and malformed frames are not this recoverable case.

Implementation: [guest writer](../resources/patches/brpatch-cached.c),
[host codec](../binradar/binradar_taosc_predicates.py), [compressed storage](../binradar/binradar_capture.py),
[branch runs](../binradar/branch_runs.py), [outcome frames](../binradar/binradar_evidence.py).
