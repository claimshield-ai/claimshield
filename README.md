# ClaimShield AI v0.2.1 — Client Demonstration Edition

**Client-ready guided demonstration using synthetic data. Not production-ready software.**

## Start in one command
```bash
docker compose up --build
```
Then visit **http://localhost:5173** and click **Run live demonstration**.

See [CLIENT_DEMO_GUIDE.md](CLIENT_DEMO_GUIDE.md) for the presentation script, manual startup, and limitations.
See [docs/ARCHITECTURE_AND_VALIDATIONS.md](docs/ARCHITECTURE_AND_VALIDATIONS.md) for the architecture and the full catalog of validation rules.

### Included
- .NET 10 optional API gateway, Python FastAPI EDI validator and cloud investigation engine
- React dashboard with three selectable guided scenarios
- Synthetic EDI 837 and cloud event samples
- Canonical telemetry, tenant-and-claim correlation, explainable deterministic scoring
- Merkle-root/HMAC demo evidence, tamper-detection endpoint, what-if preview
- Azure SQL migration and service documentation
- Automated tests

### Test
```bash
cd python-risk
pip install -r requirements.txt
pytest -q
```

**Important:** Real SHAP/LIME, hardware signing, secure time, immutable WORM, confidential execution, ZK, ML models, actual quarantine, and enterprise authorization are not yet implemented. Do not use real patient data.


## Cloud threat investigation

Cloud threat investigation answers one question about a claim: **was the claim submitted alongside suspicious cloud activity, and can we prove what we concluded?** The same logic runs in both engines (`python-risk/investigation.py` and `go-risk`), and both give the same event IDs, incident IDs, scores and Merkle roots. Full details are in [§7 of the architecture reference](docs/ARCHITECTURE_AND_VALIDATIONS.md#7-cloud-threat-investigation).

### How it works

| Step | Endpoint (`/api/v1/...`) | What happens |
|---|---|---|
| 1. Ingest | `POST telemetry/events` | Checks the required fields (`tenantId`, `eventType`, `timestamp`, `principalId`, `resourceId`). Converts the time to UTC, drops attributes that are not allowed, and gives the event a stable SHA-256-based `eventId`. |
| 2. Correlate | `POST incidents/correlate` | Links an event only when its **tenant matches** and its `claimId`/`transactionId` equals the claim. Other tenants' events are never linked. A link is an identifier match, not proof of cause. |
| 3. Score | `GET explanations/{id}` | Applies transparent rules (below) and explains every point of the score. |
| 4. Timeline | `GET incidents/{id}/timeline` | Lists linked events, oldest first. |
| 5. What-if | `POST counterfactuals/{id}/simulate` | Previews the score with one signal removed. Requires `authorized: true`. Changes nothing. |
| 6. Evidence | `POST evidence/{incidentId}/bundles`, `POST evidence/{bundleId}/verify` | Seals the events, score and claim decision into a Merkle tree signed with Ed25519. Each bundle is hash-chained to the tenant's previous bundle. |

### Threat signals and scoring

A signal fires if **any** linked event meets its condition, and each signal counts once.

| Signal | Condition | Weight |
|---|---|---|
| `unusual_region` | `unusualRegion` is true | 0.30 |
| `high_api_velocity` | `apiCallCount` > 100 | 0.35 |
| `failed_logins` | `failedLogins` ≥ 5 | 0.20 |
| `permission_change` | `permissionChange` is true | 0.25 |

**Score** = 0.05 + sum of the weights that fired, capped at 0.99.
**Label:** `HIGH` at 0.70 or more, `MEDIUM` at 0.30 or more, otherwise `LOW`.

| Guided demo scenario | Signals | Score |
|---|---|---|
| `legitimate` | none | 0.05 LOW |
| `compromised-api` | region + API velocity + failed logins | 0.90 HIGH |
| `credential-abuse` | all four | 0.99 HIGH (capped from 1.15) |

Send flags as JSON booleans. A non-empty string such as `"false"` counts as true.

### Verifying evidence offline

```bash
# Get the trusted fingerprint from GET /api/v1/evidence/public-key and store it separately from the bundle
python tools/verify_evidence.py bundle.json --public-key-fingerprint <hex> [--previous-bundle prev.json]
```

Exit codes: `0` VALID, `1` INVALID, `2` PARTIAL (chain not checked). `POST /api/v1/demo/verify-tamper/{bundleId}` shows tamper detection live: it alters a copy of the bundle, and only the original verifies.

### Cloud threat limitations

- Fixed rule weights; no trained model, SHAP or LIME.
- Activity that does not carry the claim ID is never linked.
- **Claims Intelligence → Evaluate claim** posts one fixed synthetic event, so every claim evaluated there scores 0.90 HIGH.
- The what-if preview subtracts from the capped score, so it underestimates when the score is 0.99.
- Signing key is software-only, generated per process, and changes on restart. There are no trusted timestamps.
- Everything is stored in memory and lost on restart. The Azure SQL design in [infra/migrations/002_investigation.sql](infra/migrations/002_investigation.sql) is planned, not wired in.
- **No authentication:** anyone who can reach the API can read or write any tenant's data.
- `QUARANTINE` is a label only. No traffic is blocked.


## Go engine (runs alongside Python)
`go-risk/` is a standard-library Go implementation of the `python-risk` API with the same routes and JSON contract. It runs on port 8001 by default; Python stays on 8000. `docker compose up --build` starts both: the Python dashboard is at http://localhost:5173 and the Go dashboard at http://localhost:5174. `tools/compare_engines.py` checks that the two engines return the same results. See [go-risk/README.md](go-risk/README.md).

```bash
cd go-risk
go test ./...
go run ./cmd/claimshield-risk
```


## CMS/CGS Professional 837P public companion-guide rules

See `CMS_837P_COMPANION_GUIDE_UPDATE.md` for the August 2026 v10.0 selected rule coverage, demonstration samples, and compliance limitations. The Claims Intelligence Evaluate claim button uses the `cms-837p-cgs` profile for Professional transactions; the Institutional CMS profile is unchanged.


## Client-readiness fixes (November 2026)
See [SIX_CLIENT_READINESS_FIXES.md](SIX_CLIENT_READINESS_FIXES.md) for corrected duplicate scenarios, React edit state, Ed25519 offline evidence verification, bundle hash chaining, .NET gateway routes, and claim/incident identity linking.
