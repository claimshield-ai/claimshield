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
