# Data, evidence and scope

| Component | Provenance and interpretation |
|---|---|
| `examples/document_design.json` | Synthetic six-case document interface; labels are declared test policies. |
| `examples/archive_members.py` | Temporary ZIP files with four synthetic entries. Ordinal is local to a fixed archive; no cross-revision identity is implied. |
| `reproduction/original_runner.json` | Public Git commit and blob identifiers, not source code or runtime evidence. |
| `reproduction/reanalyse.py` | Independent tokenizer and finite-domain analysis of a user-supplied frozen extracted contract file. |
| `reproduction/sqlite_conformance` | Project-authored local synthetic SQLite trial and separate oracle; generated records are compared to a previously recorded digest. |
| `reproduction/document_state` | Project-authored synthetic state-change experiment, including a deterministic Ed25519 test key. Never use that key outside the fixture. |
| `reproduction/local_expected.json` | Digests of previously preserved generated outputs. They do not authenticate the source or prove external capture coverage. |

The original pinned runner generates the provider-derived contract data used for census reanalysis. The included policies and fixtures define controlled research experiments. Counts describe those experiments. The MIT licence applies to the original materials in this repository; linked external resources retain their own terms.
