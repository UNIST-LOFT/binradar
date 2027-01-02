# The concrete oracle: QASAN and the QEMU wrapper

BinRadar uses concrete execution to ask a limited, practical question: **does a
candidate remove a known failure on the observed inputs, without contradicting
the available normal-behavior evidence?** QASAN supplies memory checks during
those executions. It is not a proof that the whole program is memory-safe, and
a non-crashing execution is not by itself proof of functional correctness.

This guide describes the current concrete engine, its instruction identities,
and its evidence limits. The [project overview](../README.md) explains the
larger verification workflow.

## Two engines, two independent oracles

The concrete checker and the symbolic tracer are separate QEMU implementations.
Do not substitute one for the other or transfer fault identities between them.

| | Concrete QASAN execution | Independent symbolic tracer |
|---|---|---|
| Implementation | Modified AFL++ `afl-qemu-trace` plus guest `libqasan.so` | BinRadar's analysis tracer |
| Memory model | Host shadow addressability, heap redzones and allocation/free contexts | Its own memcheck/provenance and logical API/request models |
| Current policy identifier | `qasan-main-v2` | `coverage-v9` |
| Failure observation | An acknowledged concrete crash with a proved main-image instruction identity | A typed guest signal or completed memory/request finding |
| Reference for comparisons | Concrete original-PoC observation | Selected artifact's committed, unmutated attempt 1, patch 0 |

A symbolic `finding-stop` means that analysis stopped at an admitted violation;
it does not assert that the guest eventually received a signal. Conversely, a
QASAN crash does not establish a symbolic finding or supply the mutation
reference. A missing original tracer reference does not erase usable concrete
evidence. See [replay](replay.md) and [verdicts](verdicts.md) for the other
engine's execution and FINAL contracts.

The independent identifiers and admission rules are defined in the public
[verifier implementation](../binradar/binradar_verifier.py).

## Supported concrete stack

The supported build is [the unified AFL++ tree](../utils/binradar-aflplusplus).
Its `afl-qemu-trace` implements BinRadar's `qemu_stacktrace` compatibility
interface directly in QEMU user mode; it is not the LibAFL QEMU interface.
Concrete probing, verification and AFL++ execution use this QASAN implementation.
The ordinary AFL++ testcase producer executes the original artifact, not patch
0 of a rewritten artifact.

Use Linux x86-64 for the documented BinRadar workflow. QASAN runtime injection
requires a dynamically linked guest with a compatible allocator/libc and
loader. A static guest cannot receive this runtime through `LD_PRELOAD`. The
host shadow implementation requires a 64-bit host address space. The presence
of ARM/AArch64 transport or reporting code does not establish equal BinRadar
support on those architectures; ARM stack reporting has additional limitations.

### Deploy QEMU and its guest library together

A compatible pair consists of the selected `afl-qemu-trace` and its
`libqasan.so`. The runtime is normally optimized with `-O2`; its x86-64 protocol
requires the QEMU decoder that recognizes the exact three-byte backdoor without
consuming the next instruction's bytes. Lowering optimization is not a
compatibility fix. Deploy both components together.

[Deployment paths](../binradar/paths.py) select the checkout build by default.
`BINRADAR_QASAN_QEMU`, set before importing the package, overrides the concrete
QEMU executable. Library resolution follows the resolved QEMU: first its sibling
`libqasan.so`, then the installation's `lib/afl/libqasan.so`. Keep initialization,
concrete generation, selection and synthesis on the same engine/library pair.
A checkout rebuild does not update an independently installed dependency.
[Temporary campaign wrappers](workflow.md#frozen-system-inputs) instead compile
both components from checkout sources in Guix unless an override is supplied;
the host build instructions below are not prerequisites for those wrappers.

Loader compatibility matters separately from engine identity. In particular, a
Guix-built preload can require a newer glibc than a host-compiler-built guest
provides. A preload or loader failure is unavailable execution, not evidence
that the patch failed or succeeded. Never silently drop QASAN or switch QEMU
implementations to obtain an apparently usable result.

For an already configured checkout build, rebuild and deploy both components:

```sh
ninja -C utils/binradar-aflplusplus/qemu_mode/qemuafl/build -j2 qemu-x86_64
cp utils/binradar-aflplusplus/qemu_mode/qemuafl/build/qemu-x86_64 utils/binradar-aflplusplus/afl-qemu-trace
make -B -C utils/binradar-aflplusplus/qemu_mode/libqasan CC=cc
uv run --locked python -m pytest -q --tb=short tests/test_qasan_lifetime.py
```

These focused checks use benign allocations, shadow-only queries and a
metadata-only FIFO harness; they do not require invalid guest accesses. Preserve
local nested-QEMU edits when selecting/configuring a build: the upstream support
script's default checkout path can stash changes. Rebuilding does not update
package pins or an installed engine/library pair.

After changing engines, regenerate affected setup artifacts and collect fresh
observations. Do not relabel saved observations as having run under the new
engine.

### Activation is presence-based

- `--asan host` and `--asan guest` request the **same** QASAN/preload path. They
  do not choose independent sanitizers.
- The presence of `AFL_USE_QASAN` also enables QASAN, even when its value is `0`.
- To request genuinely unsanitized tracing, unset `AFL_USE_QASAN` **and** use
  `--asan none`. That option alone does not clear an inherited setting.
- `--asan-include` and `--asan-exclude` are accepted compatibility arguments but
  are ignored. They do not restrict sanitizer accesses.

When enabled, QEMU initializes host shadow memory and adds `libqasan.so` to
`AFL_PRELOAD` before expanding the guest preload environment. Help text that
claims the sanitized compatibility modes do not enable QASAN is not the runtime
contract.

## How QASAN checks an execution

QASAN checks a binary without compiler-instrumenting that binary. Two cooperating
parts share one shadow engine:

1. **Guest runtime.** `libqasan.so` interposes allocation and selected libc
   operations. It registers heap intervals, poisons redzones and freed payloads,
   and explicitly checks memory ranges around supported operations.
2. **Host QEMU engine.** Translation inserts checks before supported guest
   loads/stores in eligible translated blocks. Shadow memory, allocation
   intervals, allocation/free contexts and sanitizer call contexts live in the
   host QEMU process, not in guest memory.

The in-tree engine uses `ASAN_GIOVESE`, not compiler ASan's runtime. One shadow
byte describes eight application bytes, with the mapping
`shadow = (address >> 3) + 0x7fff8000` after guest-to-host translation. A zero
shadow byte means all eight bytes are addressable; values `1` through `7` mean
only that many leading bytes are addressable. Important poison values are
`0xfa`/`0xfb` for left/right heap redzones, `0xfd` for freed heap storage, and
`0xf7` for user poison.

Automatic translated access helpers cover the implemented 1-, 2-, 4- and 8-byte
load/store paths. Explicit range checks also handle longer and unaligned ranges,
including partial first/last shadow granules. Reporting identifies the first
poisoned byte within the checked range. These mechanisms do not establish that
every possible guest operation or every libc implementation path is checked.

### Runtime-to-host protocol

Both automatic access checks and explicit runtime requests reach the same host
shadow and reporting state. The guest request API includes `QASAN_LOAD`,
`QASAN_STORE`, poison/unpoison operations, allocation/deallocation registration,
and enable/disable/state-swap operations.

The action numbers are a wire contract:

| Number | Action |
|---:|---|
| 0 / 1 | Check load / check store |
| 2 / 3 / 4 / 5 | Poison / user poison / unpoison / query poison |
| 6 / 7 | Register allocation / register deallocation |
| 8 / 9 / 10 | Enable / disable / swap state |
| 11 | Acknowledge completed guest runtime initialization (negotiated once) |

On x86-64 the transport is exactly `0f 3a f2`, with **no ModRM byte**. The action
and return value use `rax`; up to three arguments use `rdi`, `rsi` and `rdx`.
Other supported transport code uses fake syscall number `0xa2a4`, intercepted
only when QASAN is enabled.

A separate Linux guest syscall, **`0xa2a5`**, provides read-only lifetime queries
without dereferencing the queried guest bytes. Argument 1 selects the operation:
`1` returns ABI version `1`; `0` queries address/byte length in arguments 2/3.
The query returns `0` for an empty range or no freed-shadow overlap, `1` for
any overlapping `0xfd` (`HEAP_FREED`) shadow byte, `2` when the last byte
`address + length - 1` overflows uint64, and `3` when QASAN or any part of the
range's shadow is unavailable. Zero length is handled before overflow or
availability. The entire nonempty shadow span is validated before scanning.
Redzones, partial-addressability values, user poison and stack-freed poison are
**not** heap-freed results. A clear result is not a mapped-memory or
addressability test. Operation `2` returns `1` when registration is supported
and enabled. Unknown operations return `3`. Neither version nor capability
establishes that the guest loaded the runtime. After installing its hooks,
libqasan negotiates operation `2` before sending action `11` with ABI version `1`.
Until then, a nonempty representable query returns unavailable, not clear.
Old engines/kernel `ENOSYS` means provider unavailable, never permission to
substitute PLT tracking.

For the explicit GPE shadow provider the concrete engine also reports
`[qasan-runtime] [ready 1]`. SYSTEM and independent FINAL require exactly one
such acknowledgment even on the original or a zero-hit run. An ignored preload
cannot qualify silently. Rebuild both engines and the library together and
regenerate shadow-backed evidence; other providers do not require the new row.

The independent tracer implements this same query ABI when its opt-in QASAN
mode is selected. Sharing a lifetime query and the selected guest library does
not merge the two engines' fault identities or reference observations.

Thread-local `qasan_disabled` suppresses automatic translated access helpers,
not explicit check-load/check-store dispatch. Allocator internals temporarily
disable automatic checking around backend allocation to avoid recursive checks;
this is not a blanket exemption for explicit runtime range checks.

## What memory and lifetime coverage means

The allocator surrounds user allocations with 128-byte left/right redzones,
registers the exact user interval, and retains the backend base for aligned
allocations. Ordinary allocated payloads are filled with `0xff`; `calloc`
payloads are zero-filled directly. **The fill is not undefined-byte tracking.**
Reading an addressable but uninitialized payload is not a QASAN finding merely
because its value is undefined at the language level.

Allocation requests reserve a naturally aligned metadata header, a checked
rounded payload extent and a complete right redzone. Aligned routes reserve
alignment slack before rounding the user address; invalid alignments and size
arithmetic overflow fail without publishing an allocation. `posix_memalign`
leaves the output pointer and `errno` unchanged on failure. `calloc` checks
multiplication overflow; failed `realloc`/`reallocarray` retain the old allocation.
On the supported Linux runtime, `realloc(nonnull, 0)` frees and returns null.
`malloc_usable_size` reports requested payload bytes, not private backing slack.

On free, the runtime validates metadata, payload and exact allocation base,
records deallocation, poisons the payload rounded **up to `alignof(max_align_t)`
(16 bytes on supported AMD64)**, then
quarantines the chunk or returns its original backing pointer to the backend.
That represented tail padding is reserved by allocation arithmetic; it does not
include the remaining right redzone or all aligned/backing slack. A zero-byte
allocation has no freed payload extent, but its deallocation is still recorded.
Allocation intervals and allocation/free contexts remain available for reports.
This is not an exhaustive generation-aware lifetime model.

| Situation | Detection boundary |
|---|---|
| Heap out-of-bounds access | Checked access reaches poisoned redzone bytes; a larger access that bypasses poison is not inherently caught. |
| Heap use after free | Freed-region poison remains observable; reuse and coverage boundaries still matter. |
| Invalid free | Dispatcher requires an existing allocation interval and its exact base. |
| Repeated free | Poisoned-access validation and the deallocation dispatcher's existing-free-context check reject it, including zero-byte allocations. |
| Wild or untracked pointer | Detected only if it reaches poisoned shadow or produces a reported guest fatal signal. Unknown memory is not automatically poisoned. |
| Stack/global bounds or stack lifetime | Do not infer compiler-ASan-style stack/global instrumentation from the existence of shadow poison constants. This runtime's heap coverage does not establish those guarantees. |
| Uninitialized read or memory leak | Not established by this checker. |

The quarantine enforces a **52,428,800-byte (50 MiB)** FIFO budget, charged by
each retained allocation's actual backend usable bytes (`malloc_usable_size`
or its bundled-backend equivalent), including runtime metadata, redzones,
rounding and alignment slack. This excludes backend-private headers, allocator
arenas and host shadow/context metadata; it is **not a process RSS bound**.
Even zero-payload entries consume backing bytes. An entry exactly equal to the
cap is retained; larger entries and failed try-locks bypass retention and free
the original backing pointer. Insertion evicts as many oldest entries as needed,
updating both links and byte accounting under the lock.

FIFO retention delays reuse, but gives no time-based lifetime guarantee.
Eviction does not clear freed shadow; reuse unpoisons the new backing extent.
When a new allocation replaces an old interval, the concrete engine also releases
the displaced report metadata, including both saved call stacks.
Once an address is reused, a stale pointer is not distinguished from a pointer
to the new allocation. The host execution memory policy remains separate.

### Libc interception has its own boundaries

`memcpy` explicitly checks the requested source and destination ranges;
`strcpy` checks the source and destination through the computed terminator.
Internal memory routines use bounded word transfers and byte tails, and
`memmove` copies in the overlap-safe direction without a temporary payload
buffer. Zero-length and partial-granule semantics remain significant.

Do not equate an intercepted symbol with an exact pre-access check:

| Wrapper | Explicit range-check behavior |
|---|---|
| `strlen` | Checks computed length plus terminator **after** its internal scan. |
| `memchr` | Checks after scanning: all `n` bytes on a miss, but only the bytes before the hit on a match; the matched byte is omitted. |
| `strchr` | Computes length and checks the entire string plus terminator before searching, even if the match would be early. |

The interposed allocation routes include `malloc`, `calloc`, `realloc`,
`reallocarray`, `free`, `posix_memalign`, `memalign`, `aligned_alloc`,
`valloc`, `pvalloc`, `strdup` and `strndup`. Ordinary externally bound calls
from shared libraries can use these routes too; this is not a claim that hidden
libc calls, custom allocators or all DSO-internal allocations are observed.

Libc-internal optimized calls can bypass preload symbols. With `AFL_INST_LIBS`,
the runtime additionally redirects selected optimized libc entries, temporarily
changing executable mapping permissions and then restoring them. This is
optional hotpatching, not proof of universal libc interception.

Across guest `execve`, the runtime removes itself from the child preload unless
`QASAN_PRESERVE_EXECVE` is present. Do not assume sanitizer continuity into an
executed child when that policy is unchanged.

Implementation details are in the public
[allocator](../utils/binradar-aflplusplus/qemu_mode/libqasan/malloc.c),
[libc hooks](../utils/binradar-aflplusplus/qemu_mode/libqasan/hooks.c), and
[host action/access dispatcher](../utils/binradar-aflplusplus/qemu_mode/qemuafl/accel/tcg/tcg-runtime.c).

## Reading wrapper observations

The compatibility wrapper accepts these observation options:

| Option | Meaning |
|---|---|
| `--input <path>` | Replaces target argument `@@` with the input path. |
| `--patch-loc <address>` | Observes execution of the exact guest instruction, not merely its basic block. |
| `--patch-func-entry <address>` | Optional function-entry observation and file tracing. |
| `--e9-original-entrypoint <hex>` | One authenticated, nonzero executable original-ELF entry, before load bias; supplied by the host for rewritten artifacts. |
| `--e9-relocated-call <jump:call-site:return>` | Repeatable exact call-equivalent jump description for stack handling. |
| `--trace-basic-blocks` | Counts translated block executions and emits `[bb]` rows at exit. |

The wrapper accepts and removes the separator between the binary and target
arguments. Its structured rows include elapsed milliseconds. The important
fields are:

- `[qemu-exit] [kind crash]` paired with `[exit] [result crash]`: acknowledged
  crash observation. A shadow violation is reported as a concrete crash even
  though QASAN terminates the compatibility execution directly.
- `[qemu-exit] [kind end]` paired with `[exit] [result ok]`: acknowledged guest
  shutdown. This does not assert exit status zero, correct output, or preserved
  application behavior.
- `[patch-cov]`: exact patch-instruction coverage and hit count.
- `[patch-func]`: logical owner entry and its patch-hit count, not proof of
  source-level function reconstruction.
- `[stacktrace]`: observed instruction and logical shadow frames.
- `[fault-addr]`: the selected **instruction identity**, not the bad data address
  passed to QASAN. Its `idx` identifies the corresponding stacktrace row.

The host requires a usable patch-observation setup and terminal result; an
unreached or uninstrumentable patch address cannot be silently treated as a
successful probe. A crash identity additionally requires the matching runtime
exit acknowledgment and an explicitly emitted fault-address row. Defaulting a
missing address field to zero does not create a valid PC-zero observation.

### Stack and function ownership

When the actual crash PC is in the target image, that PC identifies the crash.
For a crash outside it—for example inside a shared library—the wrapper selects
the innermost target shadow frame's **return address**, using its entry only
when the return address is absent. It does not select the configured patch
function, subtract an instruction length, or use the invalid data address.
Different library failures behind the same main-image caller can therefore
share a concrete identity.

For rewritten artifacts, the authenticated original ELF entry becomes the root
only after that exact PC executes. The AFL/forkserver entry can start execution
and coverage earlier, but does not grant loader frames an original-code
identity. Revisiting the original entry does not reset accumulated observations.
Without the original-entry override, the ordinary AFL entry supplies the root.

Patch hits on calls and supported tail jumps belong to the **source** function;
the pending hit is consumed before pushing or replacing a frame. Exact relocated
calls retain call semantics before tail classification.

Tail ownership is intentionally evidence-based: a destination must be a known
entry reached with restored callee-entry stack position. The loader builds its
function-range index from sized ELF symbols or supported GNU unwind-header
metadata. Stripped binaries can work when that unwind header remains. Ordinary
intra-function dispatch does not create a new owner. Unsupported metadata,
non-entry or conditional tails, section-only unwind data without the GNU header,
and later-loaded libraries do not receive inferred ownership. A stripped cold
fragment can still resemble an entry; this is not general source-function
recovery. Unknown cases retain existing attribution rather than inventing it.

The [native wrapper](../utils/binradar-aflplusplus/qemu_mode/qemuafl/linux-user/binradar-trace.c)
is the source for these row and attribution semantics.

## Normalizing addresses without inventing identities

### PIE coordinates

The wrapper records the main ELF's load bias—not the interpreter's—as
`[main-image] [load-bias ...]`. Patch locations, function entries and relocated
call options are rebased for execution. Coverage `location` is the actual
runtime hook address, while reported fault identities and owner `entry` values
are main-image ELF coordinates with that bias removed. A matching host checks
that coverage location, load bias and configured patch location agree.

The field `raw-fault-addr` preserves the wrapper-selected instruction before
host E9 canonicalization. It is not necessarily an absolute ASLR PC: the wrapper
has already removed the main-image bias. Preserve this distinction when reading
saved observations.

### E9 relocation is exact and artifact-bound

Each rewritten artifact needs its own version-1 `.e9map.json` sidecar. It binds
the artifact and original executable SHA-256 identities and contains exact
`{relocated, original}` instruction pairs. Before execution, the runner validates
the hashes, executable ranges and pair membership against that artifact's E9
ranges. A missing, malformed or stale map is a setup error requiring regenerated
artifacts—not permission to guess an identity.

A concrete crash then receives one provenance label:

- `relocated`: the observed PC has an exact map entry; use that entry's original
  instruction PC.
- `native`: the PC is original executable code outside E9 ranges; an explicitly
  reported PC zero also remains distinguishable from absence.
- `unavailable`: no proved original instruction identity exists. Keep the
  observed address diagnostically, but do not use it for a target-fault rejection
  or malicious-input classification.

Call-relocation triples maintain stack behavior; they are **not** an alternative
instruction map. An unclaimed trampoline/helper PC must never be folded onto
`PATCH_LOC`. Setup only publishes proved executed copies; a similar-looking or
unreachable byte sequence supplies no fallback identity.

E9 can place PIE trampolines below the image base. Negative image-relative
coordinates use canonical uint64 two's-complement encoding; range membership
uses signed coordinate order. Do not serialize negative hex as `0x-...`, drop
below-base ranges, or add load bias twice.

**Illustrative comparison.** Suppose the original known failure is identified
at ELF PC `0x401230`. A rewritten execution reports `0x700040`, and that
artifact's authenticated map contains `{relocated: 0x700040, original: 0x401230}`.
The stored raw PC is `0x700040`, canonical PC is `0x401230`, and provenance is
`relocated`: it is eligible for the same-target comparison. Without that exact
entry, the result is `unavailable`, even if the PC lies near a known trampoline.
If instead the candidate completes normally, that is an observed crash-to-normal
transition—not proof that all normal behavior was preserved. These addresses
illustrate the rule; they are not addresses for a supplied target.

### Shared libraries: concrete caller identity is not DSO identity

The concrete `qasan-main-v2` oracle uses the selected main-image instruction or
caller described above. If no attributable main frame exists, an external crash
has no concrete target identity; its absolute library PC is not a portable
replacement.

The independent tracer can instead carry a verified DSO SHA-256 plus ELF
instruction offset when no main frame exists. Its current `coverage-v9` equality
also requires source and signal agreement and, for a main caller with an unwound
DSO callee, the callee image/function site (instruction offset when no function
is available). Those fields belong to that tracer's typed reference, not to the
concrete oracle. Missing DSO identity is unclassified, never an ASLR address
comparison or an invitation to borrow a concrete caller identity.

## What concrete comparisons decide

Concrete testcase admission and verification use the original PoC's **proved
concrete** fault identity. A crash on another input is eligible as a target crash
only when its identity matches that reference. Other or unresolved crashes are
not declared safe; they simply cannot supply that target comparison.

For eligible baseline/candidate observations, the concrete verifier applies:

| Baseline → candidate | Consequence |
|---|---|
| Target crash → acknowledged normal completion | Positive evidence and one total observation. |
| Target crash → same target fault | Security rejection. |
| Normal → same target fault | Security rejection. |
| Normal → normal, identical complete patch-branch vectors | Positive evidence and one total observation. |
| Normal → normal, different complete patch-branch vectors | One total observation, no positive evidence; not by itself a hard rejection. |
| Candidate predicate branch 2/trap | Hard rejection. |
| Other/unresolved candidate crash, timeout or unusable execution | No positive or total confidence evidence from that comparison. |

Confidence is positive evidence divided by total evidence, or `0.0` when the
denominator is zero. Hard rejection overrides confidence. Branch vectors are
patch-action observations, not a complete application-output oracle; see
[patch formats](patch-formats.md) and [capture](capture.md). The stricter normal
repair-firing gate used by Single selection is a separate preparation policy,
not a redefinition of this verifier table; see [workflow](workflow.md).

With feedback enabled, a persistent target failure may continue to supply
learning observations instead of stopping collection immediately. It remains a
security rejection and cannot become verified merely because collection
continued. Preparation, selection and generated predicates still require
separate FINAL verification.

## Versions, resource limits and unavailable evidence

Fresh concrete observation rows use schema **4**, with `concrete-oracle`,
`concrete-fault-valid`, `raw-fault-addr`, canonical `fault-addr`, and
`concrete-fault-source`. Only a current `qasan-main-v2` crash with explicit
validity and `native`/`relocated` provenance can authorize a concrete target
identity. Historical rows remain readable where supported, but missing proof
fields are not inferred or upgraded. This schema version is separate from
`coverage-v9` and the symbolic engine's compact evidence versions.

| Setting | Current concrete execution policy |
|---|---|
| `BINRADAR_QEMU_EXEC_TIMEOUT` | Positive finite seconds per QASAN execution; default **60**. Includes original concrete PROBE, file tracing, rewritten/cached executions and fallbacks, setup filtering and external-corpus evaluation. |
| `BINRADAR_QEMU_MEMORY_MB` | Positive decimal MiB per concrete process tree; default **6144**. Host-side sampled memory policy, not a guest allocation limit. |
| `BINRADAR_PROBE_TRACER_TIMEOUT` | Default **900** seconds for the independent original reference tracer, not extra time for concrete QASAN or file tracing. |
| `QASAN_MAX_CALL_STACK` | Sanitizer diagnostic context depth; default **16**, not a promise of complete unwinding. |
| `QASAN_SYMBOLIZE=0` | Disables optional `addr2line` symbolization; missing symbols do not by themselves invalidate an otherwise proved instruction identity. |

The [QASAN supervisor](../binradar/qasan_execution.py) samples Linux process-tree
RSS every 50 ms. When a multi-process RSS sum exceeds the cap, it refines that
sample using proportional set size where available, avoiding double-counting
shared copy-on-write pages; otherwise it falls back to RSS. A confirmed excess
kills the execution group and marks the result unusable.

This is **not a hard memory limit**: short peaks can escape sampling and an
allocation can overshoot between samples. Untouched shadow reservations are not
resident memory. There is no aggregate concurrency budget, cgroup allocation
cap or QASAN allocator overlay. Wall deadlines likewise include cleanup latency;
a shared concrete-phase cutoff can wait for an in-flight execution to reach its
own cap. Keep per-execution limits distinct from phase and producer budgets.

Fixed guest launchers for GPE replay/evaluation, Single observations, observation
planning, targeted fuzzing, timed OSPREY commands and Taosc helpers use
`LC_ALL=C.UTF-8`, overriding an inherited `LC_ALL=C`. The deployment must provide
that locale; ASCII-only `C`
is not an equivalent fallback. Host-only model/disassembly parsing and QASAN
capability queries retain deterministic `LC_ALL=C`.

The launcher avoids a shell, keeps memory policy out of guest environment
layout, registers process groups, and arranges direct-child parent-death
termination. Cleanup cannot promise control of descendants that escape the
captured group. Runs execute with caller/container permissions: deadlines,
private working copies and cleanup are **not a security sandbox**. Outer
isolation remains the deployment's responsibility.

Interpret gaps conservatively:

- Timeout, cancellation, memory-policy termination, preload failure, missing
  acknowledgment, or incomplete required branch evidence is unavailable—not a
  normal result or a passed comparison.
- A terminal-looking row from a killed execution is not sufficient evidence.
  Host cancellation and an actual guest fault must remain distinguishable.
- A crash without a proved instruction identity remains unresolved. Address
  zero is valid only when explicitly observed and admitted, not when it is a
  missing-value default.
- No finding means no finding under the executed paths and supported checks.
  It does not establish absence of the known failure or comprehensive memory
  coverage.
- No admissible observations means unavailable evidence. Completed subset
  comparisons and earlier hard rejections remain meaningful, but cannot fill
  unobserved inputs or candidates.

No build, runtime check or verification result is asserted by this guide.
