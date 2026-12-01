# ClaimShield AI v0.2 architecture and patent traceability

## Workflow
Synthetic EDI 837 -> .NET API gateway -> Python transaction evaluator -> synthetic cloud event ingestion -> normalized canonical event -> explicit tenant/claim ID correlation -> transparent rule-based cloud threat score -> explanation/what-if -> Merkle-root evidence manifest -> HMAC-signed demo bundle -> independent verification endpoint -> React command center.

## Patent claim mapping and limitations
- Original healthcare transaction patent: EDI validation and rule-based risk scoring **partial**; no production X12 compliance, trained model, micro-quarantine execution, enclave, or ZK proof.
- DE 202025105191 U1: context digest **demo only**; no remote attestation, encrypted features, federated training, true micro-quarantine or zero-knowledge audit.
- Explainable AI cloud threat dashboard: canonical telemetry, timeline, rule-contribution explanation, scenario preview **partial**; SHAP/LIME, trained threat model, model comparison and analyst feedback **not implemented**.
- DE 202025105685 U1: deterministic event hashes, Merkle tree, signed bundle and verification **demonstration substitutes**; no hardware-rooted signature, trusted monotonic time, WORM, permission-graph constraint solver, or removable evidence capsule.

## Threat model and security warnings
No real PHI. API has no authentication or authorization and all state is process-local. Demo HMAC secret defaults to an insecure local value. The verification endpoint uses a server-held secret and is not an independent public-key verifier. Tenant separation is a filter, not security isolation. Do not deploy publicly. Do not claim production forensic admissibility or patent claim completeness.

## Azure production design
API Management with OAuth2/mTLS; AKS workload identity; Event Hubs for telemetry; Azure SQL with tenant row-level security; immutable Blob Storage WORM retention for bundles; Managed HSM for asymmetric signatures; Azure confidential computing and remote attestation for protected decisions; Azure Monitor/OpenTelemetry; Azure ML for versioned XAI models. Secure monotonic timestamp and counterfactual permission-graph constraints require separate architecture and testing.
