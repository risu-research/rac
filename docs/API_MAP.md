# Analysis entry points

| Task | Entry point |
|---|---|
| Diagnose an insufficient observation | `analyze`, `project`, `design-check` |
| Find a minimum-cost observation design | `plan`, `projection-plan`, `design-check`, `refine` |
| Verify a design | `design-verify`, `verify-refinement` |
| Compare revisions and revalidate certificates | `compare`, `audit-transfer`, `recertify` |
| Explore conditional acquisition | `adaptive-plan`, `verify-adaptive`, `adaptive-next` |
| Generate and label a bounded case catalogue | `model-catalogue`, `model-plan`, `model-audit`, `model-design` |
| Assess supplied assertions or an execution trace | `assess`, `audit-execution` |
| Assess a typed, anchored timeline | Python `rac_conformance.workflow.assess` |

CLI help is available via `python -m rac_conformance COMMAND --help`. The typed timeline API is described in [execution evidence](EXECUTION_EVIDENCE.md). The lower-level modules are retained for research use; their Python interfaces may evolve. None of these commands grants permission to execute an effect.
