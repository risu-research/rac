# RAC Conformance

**Policy sufficiency and execution evidence analysis for agent interfaces**

A tool name can hide several operations that require different security decisions. A policy may allow reading and updating records but forbid deletion, even when all three operations share one tool. RAC helps identify the information needed to distinguish these operations and verify that an execution meets its declared requirements.

RAC is a Python research toolkit developed at RISU Institute. It extends *When One Tool Means Many Actions: A Conformance Criterion for Policy-Preserving Agent Interfaces*, accepted at SSR 2026 (Springer LNCS 17386; [paper DOI](https://doi.org/10.1007/978-3-032-47240-3_10)).

## What RAC can do

- Find cases that look identical to a checker but require different decisions or exact execution targets.
- Compute a minimum-cost set of observations and verify its design certificate.
- Compare policy and implementation revisions and revalidate earlier designs.
- Assess recorded execution evidence against a request, including approval, ordering, binding and effect counts.
- Verify shared Merkle proofs and reuse previously received evidence against the current trusted anchor.

## Quick start

Python 3.10 or later is required. The runtime uses only the standard library. From the repository root, run:

```sh
python -m rac_conformance design-example > design.json
python -m rac_conformance design-check design.json > report.json
python -m rac_conformance design-verify design.json --report report.json
```

The example uses six document-interface cases. The current observation cannot distinguish all policy decisions or exact targets. The analysis returns `REDESIGN_REQUIRED`, a minimum proposed model cost of 7, and a certificate. Verification prints `{"verified": true}`.

To install the package locally:

```sh
python -m pip install .
python examples/archive_members.py
```

The archive example shows why a file name can suffice for a policy decision while failing to identify the exact entry. See the [observation design guide](docs/OBSERVATION_DESIGN.md) for your own cases and the [execution evidence guide](docs/EXECUTION_EVIDENCE.md) for timeline assessment. The build requires setuptools 77 or later.

## Reproduce the research

The [reproduction guide](reproduction/README.md) links to the pinned original SSR runner, describes how to reanalyse the frozen extracted contracts, and includes selected follow-up experiments that generate their records locally.

```sh
python reproduction/replay_local.py
```

The optional document-state replay (`--document-state`) requires `cryptography`. The [data guide](docs/DATA_GUIDE.md) describes the provenance of the examples and generated evidence.

## Verify the software

```sh
python -m unittest discover -s tests -v
```

The design analysis operates on a declared finite domain and model costs. Execution assessment is retrospective; it uses a trusted request and evidence anchor. Capture coverage, source authority and live enforcement remain responsibilities of the surrounding system.

## Citation and licence

See [CITATION.cff](CITATION.cff) for the software citation and related paper. Original code, documentation and synthetic examples are available under the [MIT licence](LICENSE). Linked external materials retain their respective licences.
