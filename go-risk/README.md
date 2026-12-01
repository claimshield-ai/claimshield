# ClaimShield Go risk engine

A Go implementation of the `python-risk` service. It has the **same HTTP API**
(routes, status codes and JSON fields), so the React dashboard and the .NET
gateway work with either engine unchanged. Both engines are supported and can run
at the same time.

| | Python (`python-risk/`) | Go (`go-risk/`) |
|---|---|---|
| Default port | 8000 | 8001 |
| Dependencies | FastAPI, pydantic, cryptography | Go standard library only |
| `/health` | `{"status":"ok","version":"0.2.0"}` | adds `"engine":"go"` |

Evidence bundles use the same canonical JSON, SHA-256 Merkle tree and Ed25519
signature, so `tools/verify_evidence.py` verifies bundles from either engine.

## Layout

```
go-risk/
  cmd/claimshield-risk/   main program (flags, logging, graceful shutdown)
  internal/risk/          rules: compliance, engine, demo SNIP rules, CMS 837P/837I,
                          workflow, investigation/evidence (+ Python-compat helpers)
  internal/api/           HTTP routes and pydantic-style request validation
  Dockerfile              build from the repository root
```

| Go file | Python source |
|---|---|
| `internal/risk/compliance.go` | `compliance.py` |
| `internal/risk/engine.go` | `engine.py` |
| `internal/risk/demo_rules.go` | `demo_rules.py` |
| `internal/risk/cms_837p.go` | `cms_837p_cgs.py` |
| `internal/risk/cms_837i.go` | `cms_837i_cgs.py` |
| `internal/risk/workflow.go` | `workflow.py` |
| `internal/risk/investigation.go` | `investigation.py` |
| `internal/api/server.go` | `api.py` |

## Run (requires Go 1.22+)

```powershell
cd go-risk
go run ./cmd/claimshield-risk                 # http://127.0.0.1:8001
# or build a binary
go build -o bin/claimshield-risk.exe ./cmd/claimshield-risk
```

| Flag | Environment variable | Default |
|---|---|---|
| `-addr` | `CLAIMSHIELD_ADDR` | `127.0.0.1:8001` |
| `-samples` | `CLAIMSHIELD_SAMPLES_DIR` | nearest `samples/` folder above the working directory |

Point the dashboard or the gateway at the Go engine:

```powershell
# Dashboard directly on Go (second instance on 5174, next to the Python one on 5173)
cd frontend; $env:API_PROXY_TARGET="http://localhost:8001"; npm run dev -- --port 5174

# Or the .NET gateway on Go
cd backend/ClaimShield.Api; $env:RISK_URL="http://localhost:8001"; dotnet run --urls http://localhost:5051
```

With Docker, `docker compose up --build` starts both stacks: Python at
http://localhost:5173 and Go at http://localhost:5174.

## Test

```powershell
cd go-risk
go test ./...
```

The Go tests are ports of `python-risk/tests`. To check that the two engines
agree, run both services and compare them:

```powershell
python tools/compare_engines.py --python http://127.0.0.1:8000 --go http://127.0.0.1:8001
```

This sends identical requests to both engines and compares the results field by
field: every sample under each claim type and payer profile, seeded random
mutations of the samples, telemetry, what-if, validation errors and the guided
demo. It also verifies Go evidence bundles with the Python verifier. When you
change a rule, change it in both engines and re-run this.

## Known difference

`python-risk/cms_837i_cgs.py` looks up the segment index with `field[:3]`, which
gives `'GS0'` for `GS08`. Python therefore returns HTTP 500 when an 837I file is
checked with the `cms-837i-cgs` profile and GS08 is wrong. The Go engine reports
the intended `CMS837I.GS08` finding. Against a Python copy with that one lookup
corrected, `compare_engines.py` reports no differences.

## Same limitations as the Python engine

Synthetic data only. The engine does not certify against the licensed TR3. Its
scoring is rule-based, not trained AI. Its Ed25519 signing is software-only. All
state is in memory and resets on restart.
