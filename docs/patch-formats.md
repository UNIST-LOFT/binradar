# Patch formats and setup

Before reading a predicate, identify **which interface supplied it**. A true
value can mean either “continue” or “repair”. The current runtime executes
*branch descriptors*, not arbitrary C or the original source text.

| Interface | What requests the error action? |
|---|---|
| Generic Taosc `predicates` file or generic public replay request | The source predicate evaluates to zero. |
| Generic BinRadar branch descriptor | The encoded expression evaluates to nonzero. Setup already inserted the inversion. |
| CWE-805 ERM source | No single tracked allocation slot satisfies the complete safe condition. |
| [GPE/1 native generation](gpe.md#build-a-native-generation) | The typed Boolean guard is true. There is no implicit inversion. |

For rebuilt ERM and direct CWE-805 patches, branch `0` preserves original flow,
`1` takes the selected action, and `2` records an evaluation trap without
transferring control. A nonzero destination names a recovery edge. Destination
zero means **exit 128 on branch 1**, not a null jump. Table ID 0 is the neutral
control. Do not confuse the patch ID, destination and branch value.
In direct cached launches, `PATCH_ID=0` alone does not select neutral behavior:
the descriptor `TAOSC_PRED=p0` does. See [candidate activation](synthesis.md).

## Identify the family

Ordinary `binradar-setup setup` prefers a recognized `patch-format` and checks
its supporting artifacts. For older workdirs without a recognized format it
uses the allocator traces, site/fault relationship and predicate grammar.
`BINRADAR_PATCH_KIND` in the resulting `binradar.env` tells you what was built.
GPE-only options such as `--heap`, `--destination`, `--observation-plan` and
`--stack-size` require `--generate-gpe`; they are errors in ordinary or other
generation modes, not settings silently ignored by those modes.

| Input format | Kind | Source and artifact |
|---|---|---|
| `ERM generic` | `generic-erm` | Textual signed integer predicates; rebuild the candidate table. |
| `ERM CWE-805` | `CWE805-erm` | Typed allocation predicates with allocator instrumentation. |
| `Single CWE-805` | `CWE805-direct` | Rebuild a single effective-address and access-width guard, no predicate list. |
| `Single CWE-369`, `Single CWE-617`, `Single CWE-823` | `taosc-specialized` | Use a prebuilt `.brpatched` when present; no such binary means zero candidates. |

`Single CWE-416` and `ERM CWE-416` are upstream labels. The current selector
prepares generic ERM for these; neither establishes a lifetime provider. A
native `predicate.fann` is not a textual predicate list. Renaming it does not
convert it. A selected ERM workdir still needs [candidate generation](synthesis.md).

## Generic ERM: read a descriptor

Consider the safe source `rax != 0`. Setup lowers it to `(rax != 0) == 0`.
In prefix notation the result is `=!v0p0p0`: `=` is equality, `!` is binary
inequality, `v0` reads `rax`, and `p0` is zero. The candidate fires at zero.
Passing an already inverted source to setup would reverse the decision again.

The 16 general registers are signed 64-bit expression inputs. Arithmetic
addition, subtraction and multiplication wrap. Division truncates toward zero;
zero divisors and signed minimum divided or reduced modulo −1 trap. `&&` and
`||` short-circuit left to right and produce 0 or 1. Bitwise operations are
eager. `valid(o0) && o0 > 5` checks [slot availability](observations.md) before
using the value. The inner expression encodes as `AV0>o0p5`; the outer
zero-test is separate. A captured stack prefix does not by itself add generic
stack operands.

## Allocation-aware ERM: one object must satisfy the expression

A *clamp* is a half-open interval `[begin,end)`. The runtime examines a
projection of 256 slots, from index 255 down to 0, including empty slots. It
evaluates the **entire** safe expression on each slot. The first true result
preserves the original flow; exhaustion requests repair. A trap visited before
a witness stops evaluation immediately.

Suppose the two nonempty slots are `[100,115)` and `[200,300)`, `rax=110`
and `rcx=5`. Consider the following condition:

```text
(s->rax >= i->begin && s->rax < i->end) && (4 * s->rcx < i->end - i->begin)
```

The first interval contains the pointer but has span 15. The second has room
for 20 bytes but does not contain the pointer. There is no witness. Combining
the two separate successes would incorrectly preserve execution. Also note
that the size leaf tests the **total span**, not bytes remaining after `rax`.

| Descriptor | Meaning |
|---|---|
| `c1p0` | `rax` is inside this interval. |
| `c2p2q4` | Four times `rcx` is strictly less than the unsigned span. |
| `c3Ac1p0c2p2q4` | Both preceding tests on the same slot. `A` and `O` mean logical AND and OR. |
| `c4p3q1` | `rdx` is at most the span of a nonempty interval. |
| `c3AV1c5o1Gp3` | `valid(o1) && o1 >= s->rdx`; independent of interval contents. |
| `c3OI1c5o1Gp3` | `!valid(o1) \|\| o1 >= s->rdx`; absence preserves flow. |

The `c` numbers are node kinds, not format versions. Size scales are 1, 2,
4 or 8. Unsigned multiplication overflow traps when evaluated, even on an
empty slot. Stack indexes count **elements**: `s16i16` starts 32 bytes above
`rsp`; `s64i16` starts 128 bytes above it. Every possible read must fit the
bound stack, including reads behind a short circuit. Observation validity is
not proof that a pointer lies inside a live object.

## Direct checks and allocation scope

Direct CWE-805 uses the effective address and byte width supplied by E9. For
an access of positive width `n` at `a`, a single tracked object must satisfy:

```text
begin <= a && a < end && n <= end - a
```

This permits the last byte without computing a wrapping `a+n`. An existing
zero-width access does not fire. For `[100,116)`, `(114,2)` fits and `(114,4)`
does not. A pointer-membership leaf alone cannot tell these apart.

Where the main image exposes suitable allocator entries and returns, the PLT
provider tracks live allocations and retirement on free or realloc. Direct
checks can consult the full live table. ERM sees a bounded projection: objects
containing current register pointers first, then recent live objects. A live
object referenced only from the stack can be omitted. Older traced allocation
hooks instead maintain a bounded history. Neither mechanism establishes
visibility into every allocation made inside a shared library.

## From a source line to a running binary

1. Setup reads and validates one source snapshot. It builds initial artifacts,
   probes the original representative and tests candidates. A known trap or
   the same normalized fault rejects. An unusable execution may leave a
   candidate in the set; that is **not** a successful observation.
2. `filter.sbsv` records original IDs, survival and compact replacement IDs.
   Setup uses the in-memory survivors, not a prior run's filter log. The
   runtime manifest records the physical `source_line`; ID 3 need not be line 3.
3. `.brpatched` contains at most the first 30 survivors. For a multi-candidate
   ERM set, `.brcached` and `brpatches.sbsv` can cover all survivors. Singleton
   direct and specialized builds do not have this facility. Neutral mutation
   generation is a distinct empty-manifest build.
4. `--target-patches all` is the default. Check `binradar-setting.sbsv` for
   `all-expanded`, `all-within-compiled` or `all-clamped` and the reason. An
   already active ID above compiled capacity cannot run through a missing
   static table entry. `--target-patches top-30` explicitly limits scope.

Each executable needs its **own** E9 map, exclusion ranges, relocated call
information and observation sidecar. A relocated instruction is not the patch
site just because it lies in generated code. After changing a plan, hook set,
plugin or ABI, rebuild the affected artifacts together and regenerate dependent
[captures](capture.md). Keep prior workdirs under their original identities.

Implementation: [setup](../binradar/binradar_setup.py), [predicate formats](../binradar/binradar_taosc_predicates.py),
[artifact selection](../binradar/binradar_artifacts.py), [guest evaluator](../resources/patches/brpatch.c).
