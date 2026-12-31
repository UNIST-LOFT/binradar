# BinRadar field guide

BinRadar asks whether a patch fixes a **known** failure without changing normal
behavior. A patch is more than a condition: it also has a site, a recovery
action and a particular instrumented binary. Changing any of those can change
what the same condition does.

For installation and runnable subject recipes, start with the
[project README](../README.md). For a saved run, start with
[reading a verdict](verdicts.md).

## Follow a patch through the current pipeline

| Question | Read |
|---|---|
| What do I need after `taosc-init`? Which inputs count? | [Preparation and selection](workflow.md) |
| What does a true predicate mean? Which binary runs it? | [Patch formats and setup](patch-formats.md) |
| When are registers insufficient? What does an empty plan mean? | [Observation planning](observations.md) |
| What can a synthesizer propose, evaluate and publish? | [Candidate synthesis](synthesis.md) |
| Did the patch pass, or did the run just finish? | [Reading a verdict](verdicts.md) |

## Understand the evidence

| Question | Read |
|---|---|
| Which execution established the original failure? | [The concrete oracle](concrete-oracle.md) |
| When can one execution stand in for another candidate? | [BRCH captures and branch equivalence](capture.md) |
| What survives a snapshot, a timeout or a server restart? | [Mutation execution and resident replay](replay.md) |
| How can evidence grow while comparisons stay fixed? | [Incremental GPE evidence and epochs](incremental-evidence.md) |
| How do I try fixed guards first, then synthesize and publish a candidate? | [GPE synthesis over sealed evidence](gpe-synthesis.md) |
| How do collection and search overlap under one resumable subject budget? | [Concurrent GPE subject coordinator](coordinator.md) |
| Do two saved campaigns declare equal subject budgets and resource caps? | [Campaign comparison limits](campaign-comparison.md) |
| Which type information is actually used? | [Experimental type inference](type-inference.md) |

## Reference material

- [SBSV log format](sbsv.md) — schemas, typed fields and parsing structured logs.
- [OSPREY paper](osprey.md) — the original research paper, distinct from
  [BinRadar's implementation](type-inference.md).

## Explore the standalone patch language

[General Patch Expression (GPE/1)](gpe.md) specifies one Boolean **error**
guard for fixed and synthesized candidates. It includes a compiler example,
the grammar, memory-provider contracts and binary test vectors. Its opt-in
generation, replay and evidence-pool commands are separate from ordinary
workflow entry points. **It is not the input format of the ordinary selector,
setup, replay service or verifier.**
In particular, a current generic *safe* predicate and a GPE *error* guard
have opposite polarity. Do not copy one into the other interface.
