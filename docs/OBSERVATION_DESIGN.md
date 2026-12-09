# RAC Conformance: first analysis

RAC finds when declared observations cannot determine a policy decision, an exact binding or another categorical audit target. It computes a minimum-cost shared observation design over finite cases and checks the result with a separate certificate verifier. It neither executes nor authorizes requested effects.

## Try it in three commands

Python 3.10 or later; the runtime uses only the standard library. From a source checkout replace `rac-conformance` with `python -m rac_conformance`. From an installed package, use:

```sh
rac-conformance design-example > design.json
rac-conformance design-check design.json > report.json
rac-conformance design-verify design.json --report report.json
```

Use UTF-8 JSON files. The example contains six synthetic document-interface cases. `POST` is shared by all cases. The policy disallows deleting private documents, while the binding target identifies the action and exact document. These labels are illustrative, not derived from a live service.

Expected: `REDESIGN_REQUIRED`, current cost 1, policy minimum error 1/6, binding minimum error 5/6. The certified proposal selects `action`, `object`, `visibility` at model cost 7. Both target projections have zero minimum error. Verification prints `{"verified": true}`. It verifies the report against the input, not whether the declared catalogue is complete. `authorization` is always false.

## Supply your own cases

Edit the generated manifest. `scope` identifies the system, implementation revision, policy revision, observation schema and domain. `problem.costs` defines up to 16 candidate observation blocks with nonnegative integer model costs. `current` names the blocks currently recorded. Each obligation has a unique name, `phase` (`pre_action` or `retrospective`), an explicit `available` list, `targets` and finite `cases`. Each case has a unique string ID within its obligation, JSON-valued `fields` and categorical `targets`. Available values and target values cannot be missing or null. Supply independently determined ground truth; don't treat an existing policy engine's output as inherently correct. Phase availability is asserted by the caller. A post-action observation must not be declared available before action just to obtain a feasible design.

The report returns per-obligation errors and an opposing case-ID pair if applicable. The proposed selection is one minimum-cost design; the certificate verifies feasibility and a lower bound, not uniqueness. If no design exists under the declared constraints, `NO_SUFFICIENT_DESIGN` includes a verified impossibility witness. Costs are not bytes or latency unless calibrated accordingly. A finite minimum is not a log-retention or authorization rule.

## Automation contract

`design-check` exits 0 for a valid analysis, including an insufficient current design. Use `--require-current` to return 1 if the current design is insufficient, while retaining the JSON report on stdout. `design-verify` exits 0 for a valid report (even a valid impossibility result) or 1 for a rejected report. Malformed input, unreadable file and invalid options return 2. Use the status field to interpret the result. The report binds the full manifest, including scope and current observations, to its SHA-256. It is not a signature. Keep the input independently of the report.

