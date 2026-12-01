# Patent claim mapping and evidence status

Sources: attached `AI-Secured Cloud Platform...docx` claims 1–5 and `DE 202025105191 U1` claims 1–5.

| Claimed capability | Current PoC | Next implementation evidence |
|---|---|---|
| Secure ingestion | Local unauthenticated endpoint (partial only) | mTLS, tenant auth, Azure Event Hubs |
| Structural and semantic validator | Basic syntax and demo constraints (partial) | Full X12 5010 implementation guide tests |
| ML-based fraud scoring | Heuristic only (not implemented) | Trained, calibrated model and metrics |
| Threat mitigation | QUARANTINE decision label only (partial) | Actual substream queue routing and isolation |
| Immutable audit | SHA-256 context digest only (not implemented) | Hash-linked signed append-only event records |
| Remote attestation / enclave | Not implemented | Measured runtime evidence, key-release denial test |
| Grammar-aware auto-repair | Not implemented | Minimal edit proposals, reviewer approval |
| Privacy-preserving risk evaluation | Not implemented | HE/MPC computation verification |
| Temporal causal graph | Not implemented | Entity graph and motif test cases |
| Federated learning / DP / drift | Not implemented | Privacy accounting and aggregation stop test |
| Zero-knowledge compliance proof | Not implemented | Prover/verifier and tamper tests |
| Risk-adaptive micro-quarantine | Not implemented | Isolated routing with baseline QoS measurement |
| Validity-context mark | Basic digest only (partial) | Hash of canonical policy/model/consent/runtime manifests |
| Deception beacons | Not implemented | Controlled canary incident simulation |

No assertion of legal novelty, full claim practice, security certification, or regulatory compliance is made by this PoC.
