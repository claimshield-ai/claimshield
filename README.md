# ClaimShield AI v0.2.1

ClaimShield AI checks healthcare claims and the cloud activity around them, and records what it found in tamper-evident evidence that anyone can verify.

Healthcare claims are now submitted through cloud APIs. A fraudulent or duplicate claim and a compromised cloud credential are usually investigated by different teams with different tools. ClaimShield brings the two together. For each claim it answers three questions:

1. **Is the claim valid?** It checks an X12 837 claim, professional (837P) or institutional (837I), in layers and gives it a decision.
2. **Was it submitted alongside suspicious cloud activity?** It links cloud telemetry for the same tenant and claim, then scores the risk with an explanation of every point.
3. **Can we prove what we concluded?** It seals the claim decision, the linked events and the score into a signed, hash-chained evidence bundle that can be checked offline.

### What it does

| Area | What happens |
|---|---|
| **Claim validation** | Parses the X12 837 file, then runs, in order: HIPAA/CMS envelope preflight, demonstration SNIP checks (types 2–7), the selected CMS/CGS companion-guide rules for 837P and 837I, and claim- and line-level workflow checks. It also flags claim risk, such as a duplicate claim ID or a high charge amount. |
| **Claim decision** | Each claim ends as `ACCEPT`, `REVIEW`, `QUARANTINE` or `REJECT`, with the rule behind every finding. |
| **Cloud threat investigation** | Takes in cloud telemetry (sign-ins, API calls, permission changes), links it to a claim by tenant and claim ID, and scores it with transparent, weighted rules. Includes a timeline and a what-if preview. See [below](#cloud-threat-investigation). |
| **Forensic evidence** | Seals each incident into a Merkle tree signed with Ed25519 and chained to the tenant's previous bundle. Changing any sealed value makes verification fail. |

### Cloud threat detection

A valid-looking claim can still come from a stolen API key or a hijacked account. ClaimShield looks at the cloud activity behind each claim to catch this.

**Threats it detects.** Four signs that the credential or account behind a claim may be compromised:

| Threat | What it looks for | Why it matters |
|---|---|---|
| Access from an unusual location | `unusualRegion` is true | Use of a stolen credential from outside the normal region |
| API flooding or scripted abuse | More than 100 API calls in the event | Automated bulk submission or data scraping through a claims API |
| Brute-force sign-in attempts | 5 or more failed sign-ins | Password guessing or credential stuffing before access was gained |
| Privilege escalation | `permissionChange` is true | An attacker giving themselves more access to keep control or widen it |

**How it detects them:**

1. **Collect:** cloud events (sign-ins, API calls, role changes) are sent to the telemetry API. They are checked, converted to UTC, stripped of unneeded fields and given a stable ID.
2. **Link:** events are tied to a claim only when the tenant matches and the event carries that claim's ID. One tenant's activity is never mixed with another's.
3. **Score:** each threat found adds a fixed weight to a base of 0.05, up to 0.99. The result is rated `LOW`, `MEDIUM` (0.30 or more) or `HIGH` (0.70 or more).
4. **Explain:** the result lists exactly which threats fired and how much each added, so an analyst can see why the score is high. There is no hidden model.
5. **Investigate:** analysts get a time-ordered timeline of the linked events and a what-if preview that shows the score with one threat removed.
6. **Prove:** the events, score and claim decision are sealed into a signed evidence bundle for audit or handover.

**Example:** a claim submitted through an API key that made 165 calls from an unusual region after 7 failed sign-ins scores **0.90 HIGH**. Add a permission change and it reaches **0.99 HIGH**. Normal activity on the same claim scores **0.05 LOW**.

The cloud threat score is reported next to the claim decision and does not change it, so reviewers see both the claim risk and the account risk. Full API details, scoring rules and limitations are in [Cloud threat investigation](#cloud-threat-investigation) below.

### How it is built

| Component | Path | Role |
|---|---|---|
| Dashboard | `frontend/` | React + Vite app with four tabs: Guided Client Demo, Claims Intelligence, Threat Investigation, Forensic Evidence. |
| Python engine | `python-risk/` | FastAPI reference implementation of all validation, investigation and evidence logic (port 8000). |
| Go engine | `go-risk/` | Standard-library Go port with the same API and identical results (port 8001). |
| API gateway | `backend/ClaimShield.Api/` | Optional .NET 10 gateway that passes requests to either engine (port 5050). |
| Tools | `tools/` | `verify_evidence.py` checks a bundle offline. `compare_engines.py` confirms both engines agree. |
| Samples | `samples/` | Synthetic EDI claims and cloud events used by the guided scenarios. |

All data in this repository is synthetic. Do not use real patient data.

## Start in one command
```bash
docker compose up --build
```
Then visit **http://localhost:5173** and click **Run live demonstration**.

See [CLIENT_DEMO_GUIDE.md](CLIENT_DEMO_GUIDE.md) for the presentation script, manual startup, and limitations.
See [docs/ARCHITECTURE_AND_VALIDATIONS.md](docs/ARCHITECTURE_AND_VALIDATIONS.md) for the architecture and the full catalog of validation rules.

### Included
- .NET 10 optional API gateway, Python FastAPI EDI validator and cloud investigation engine
- Go engine with the same API and identical results
- React dashboard with three selectable guided scenarios
- Synthetic EDI 837 and cloud event samples
- Canonical telemetry, tenant-and-claim correlation, explainable deterministic scoring
- Ed25519-signed, hash-chained Merkle evidence bundles, offline verifier, tamper-detection endpoint, what-if preview
- Azure SQL migration and service documentation
- Automated tests for both engines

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

Other read endpoints: `GET telemetry/events?tenantId=...` (one tenant's events), `GET incidents/{id}`, `GET evidence/{bundleId}`, and `GET evidence/public-key`.

### Telemetry event format

| Field | Required | Notes |
|---|---|---|
| `tenantId` | Yes | Events are only ever linked within the same tenant. |
| `eventType` | Yes | Free text, for example `API_ACCESS`, `SIGN_IN` or `ROLE_ASSIGNMENT`. |
| `timestamp` | Yes | ISO 8601 with a time zone (`Z` or `+hh:mm`). Times without a zone are rejected. Stored as UTC. |
| `principalId` | Yes | The identity that acted, such as a user, service principal or API key. |
| `resourceId` | Yes | What was accessed. |
| `attributes` | No | Only these keys are kept, and any others are dropped: `claimId`, `transactionId`, `apiCallCount`, `failedLogins`, `unusualRegion`, `permissionChange`, `ipCategory`. |

A missing or empty required field returns HTTP 422. Because `eventId` is a hash of the normalized event, posting the same event twice gives the same ID and stores it once.

### Cloud score vs. claim decision

The cloud threat score and the claim decision are **separate results**. The claim decision (`ACCEPT`, `REVIEW`, `QUARANTINE` or `REJECT`) comes from EDI validation and claim risk (duplicate claim ID, high amount). The cloud threat score comes only from linked telemetry. The incident shows both side by side and seals both into the evidence bundle, but the cloud score never changes the claim action.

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

Each explanation also returns `featureContributions` (the weight of each signal that fired), `modelId` (`transparent-rule-demo-v0.2`) and a plain-language `explanation`.

### Try it end to end

With the stack running (`docker compose up --build`, Python API on port 8000):

```bash
API=http://localhost:8000/api/v1

# 1. Ingest a suspicious event tied to claim CLM-1001
curl -s -X POST $API/telemetry/events -H 'Content-Type: application/json' -d '{
  "tenantId": "tenant-a", "eventType": "API_ACCESS", "timestamp": "2026-10-10T12:00:00Z",
  "principalId": "svc-claims-api", "resourceId": "claims-ingress",
  "attributes": {"claimId": "CLM-1001", "apiCallCount": 165, "failedLogins": 7, "unusualRegion": true}
}'

# 2. Correlate it with the claim (returns incidentId and cloudThreat)
curl -s -X POST $API/incidents/correlate -H 'Content-Type: application/json' -d '{
  "tenantId": "tenant-a", "transactionId": "CLM-1001", "decision": {"action": "REVIEW"}
}'
# -> cloudThreat.score 0.9, label HIGH

# 3. Preview the score without the API-velocity signal
curl -s -X POST $API/counterfactuals/<incidentId>/simulate -H 'Content-Type: application/json' \
  -d '{"removeSignal": "high_api_velocity", "authorized": true}'
# -> before 0.9, after 0.55

# 4. Seal and verify the evidence
curl -s -X POST $API/evidence/<incidentId>/bundles      # returns bundleId
curl -s -X POST $API/evidence/<bundleId>/verify          # valid, contentValid, chainValid
```

To run a whole guided scenario in one call, use `POST /api/v1/demo/run/{scenarioId}` with `legitimate`, `compromised-api` or `credential-abuse`.

### What an evidence bundle contains

| Part | Contents |
|---|---|
| `payload.evidence` | The linked events and the claim decision. |
| `payload.explanation` | The full cloud threat score and its signal breakdown. |
| `payload.provenance` | A Merkle tree with one leaf per event, plus a leaf for the score and one for the decision. Includes the `root`. |
| `payload.previousBundleHash` | Hash of the tenant's previous bundle, or `null` for its first one. |
| `signature`, `publicKey`, `publicKeyFingerprint` | Ed25519 signature over the canonical JSON payload, plus the key needed to check it. |

`verify` returns `contentValid` (the signature, ID and Merkle root all match), `chainValid` (the link to the previous bundle holds) and `valid` (both are true). Changing any sealed field, even the score, makes the bundle invalid.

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


## Contributing
Commits to this repository should be signed so GitHub shows them as **Verified**. To set this up with an SSH key:

```bash
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/<your-signing-key>.pub
git config --global commit.gpgsign true
```

Add the same public key on GitHub under **Settings → SSH and GPG keys → New SSH key**, with key type **Signing Key**. Your `user.email` must be an email verified on your GitHub account (your `@users.noreply.github.com` address works).
