# What type information does BinRadar use?

BinRadar's tracer includes an experimental analysis inspired by
[OSPREY (Zhang et al., IEEE S&P 2021)](https://doi.org/10.1109/SP40001.2021.00051).
It learns from an **executed baseline**, not from all possible paths. It is not
a reproduction of the authors' unpublished implementation or a source-level
type oracle. The distinction matters when interpreting a verification run:
**the default does not run probabilistic type decoding.**

## Two products, not two accuracy levels

| `BINRADAR_OSPREY_ANALYSIS_MODE` | Product | Effect on state planning |
|---|---|---|
| `mutation` (environment default) | Bounded immutable index of observed cells, pointer relations and extents | Usable compact advice can inform the plan. |
| `full` (research opt-in) | Relations, factor graph, posterior beliefs and decoded structural model | No compact advice is installed. Planning uses the generic path. |

The orchestrator enables this collection only for the BINRADAR phase. The
original probe and other orchestrated modes disable it. A rejected or absent
model leaves generic planning available. This is distinct from failing to
collect the underlying execution evidence needed by the [tracer](replay.md).

Type analysis does **not** add predicate operands. An inferred field is not
an authorized guest read. Only a bound [observation plan](observations.md)
can supply additional runtime slots, and each use still has an availability
status.

## What forms one sample?

Collection starts before the function-entry snapshot. The parent freezes the
prefix; the unmodified patch-0 child contributes the suffix after entry. The
union is one sample, not two votes for a fact seen on both sides. Mutated
children do not add structural facts to that sample.

The analysis identifies a memory chunk by region, signed offset and width:

- **Global:** image-relative storage.
- **Stack:** the frame associated with a function.
- **Heap:** allocation site for comparison across instances. A live instance
  still requires object identity and generation supplied by provenance.

For example, a four-byte read at offset 8 and an eight-byte read at offset 8
are different observations. Reuse of the same numeric heap address after a
free does not make the new object the old one. Merging by raw address would
lose both distinctions.

| Observed fact | Interpretation and limit |
|---|---|
| Access | An instruction read or wrote a particular chunk. Width alone does not establish signedness. |
| Base address | The access used a particular address origin, not just a numerically similar scalar. |
| Copy | A matching-width value flowed from one chunk to another through supported operations. |
| Points-to | A stored value has supported address provenance. Numeric containment alone is insufficient. |
| Allocation size | A successful allocation requested that size. This is not allocator usable size. |
| Possible array | Checked positive `calloc` geometry provides evidence for count and element width, not a declaration. |

A single observed path gives observed-path support of one for facts on that
path. It does not justify a claim about other inputs, branches or invocations.

## How full analysis differs

Full analysis builds structural candidates from observed chunks, addresses and
region boundaries. It considers scalars, arrays with a stride, fields and
pointer relationships. Deterministic rules generate relations and bounded
factors; statistical inference assigns beliefs. The decoder chooses compatible
storage roles across overlapping candidates. Storage layout and the type of a
pointer's value are separate questions.

The base calculation uses bounded exact inference over connected components.
Secondary inference uses synchronous belief propagation with damping of 0.5
in probability space. Convergence requires a maximum marginal change below
`1e-6` for ten consecutive rounds, with at most 500 iterations. New structural
consequences can expand the graph and require another solve. The reporting
threshold is not the convergence criterion.

An overflowed fact table, unsupported shared-VM behavior, exceeded graph or
work bound, invalid numerical result or nonconvergence cannot publish a partial
model as a usable one. Check collection and analysis status separately from
whether the ordinary verification phase ran. The supported collection model
assumes a single-threaded x86-64 guest with recognized allocator lifetimes.
No claim is made about unions, source names, signed primitive types, custom
allocator discovery or C++ object semantics.

## Evaluate a model, not a patch

The [evaluation CLI](../binradar/osprey_evaluation.py) reads an explicit manifest of
paired debug and stripped builds, inputs and functions. Reviewed JSON ground
truth can accompany a row. Otherwise the supported DWARF reader handles simple
globals and frame-relative storage and counts unsupported expressions as
exclusions. For already collected evidence, the manifest must pin model,
facts, graph and tracer log artifacts by checksum and identify the tracer
revision. Supply the actual producing revisions, not just today's checkout.

```sh
uv run osprey-evaluation --manifest "$MANIFEST" --output-prefix "$OUTPUT" \
  --tracer-commit "$TRACER_REV" --superproject-commit "$PROJECT_REV" --repeat 2
```

Repeated evaluation compares stable result rows separately from timing and
memory measurements. Reproducible output and finite beliefs are not accuracy
results. Strict stack-layout ranking remains unresolved; reviewed-corpus
accuracy and end-to-end benefit are not established. A model score does not
supply a patch [verdict](verdicts.md).
