# ClaimShield AI architecture and validation reference

**Version:** 0.2.1 (Client Demonstration Edition) · **Updated:** 2026-11-30

This document explains how ClaimShield AI is built, how a claim moves through it, and
every validation it runs. It describes the code as it is today. It replaces the
signing details in [v02-architecture.md](v02-architecture.md), which still refers to
HMAC; evidence is now signed with Ed25519.

> **Scope warning.** ClaimShield AI is a demonstration that uses synthetic data only.
> It is not licensed X12 TR3 validation, not certified SNIP 1–7, not Medicare
> adjudication and not a HIPAA compliance attestation. Do not send real patient data.

---

## Contents

1. [System overview](#1-system-overview)
2. [Components](#2-components)
3. [Request flows](#3-request-flows)
4. [Validation architecture](#4-validation-architecture)
5. [Validation catalog](#5-validation-catalog)
   - [5.1 API request validation](#51-api-request-validation)
   - [5.2 X12 parsing conventions](#52-x12-parsing-conventions)
   - [5.3 Transaction evaluator](#53-transaction-evaluator-enginepy--enginego)
   - [5.4 HIPAA/CMS preflight](#54-hipaacms-preflight-compliancepy--compliancego)
   - [5.5 Demo SNIP rules](#55-demo-snip-rules-demo_rulespy--demo_rulesgo)
   - [5.6 CMS/CGS 837P companion guide](#56-cmscgs-837p-companion-guide-cms_837p_cgspy--cms_837pgo)
   - [5.7 CMS/CGS 837I companion guide](#57-cmscgs-837i-companion-guide-cms_837i_cgspy--cms_837igo)
   - [5.8 Workflow claim and line checks](#58-workflow-claim-and-line-checks-workflowpy--workflowgo)
   - [5.9 Telemetry validation](#59-telemetry-validation)
   - [5.10 Cloud threat scoring](#510-cloud-threat-scoring)
   - [5.11 What-if (counterfactual) validation](#511-what-if-counterfactual-validation)
   - [5.12 Evidence bundle verification](#512-evidence-bundle-verification)
   - [5.13 Sample file access](#513-sample-file-access)
6. [Decision and status model](#6-decision-and-status-model)
7. [Cloud threat investigation](#7-cloud-threat-investigation)
   - [7.1 Purpose and scope](#71-purpose-and-scope)
   - [7.2 Data model](#72-data-model)
   - [7.3 Lifecycle](#73-lifecycle)
   - [7.4 Step 1: telemetry ingestion](#74-step-1-telemetry-ingestion)
   - [7.5 Step 2: correlation into an incident](#75-step-2-correlation-into-an-incident)
   - [7.6 Step 3: threat scoring and explanation](#76-step-3-threat-scoring-and-explanation)
   - [7.7 Step 4: timeline](#77-step-4-timeline)
   - [7.8 Step 5: what-if simulation](#78-step-5-what-if-simulation)
   - [7.9 Step 6: forensic evidence](#79-step-6-forensic-evidence)
   - [7.10 Worked example](#710-worked-example)
   - [7.11 Dashboard behavior](#711-dashboard-behavior)
   - [7.12 Investigation API reference](#712-investigation-api-reference)
   - [7.13 Storage design](#713-storage-design)
   - [7.14 Investigation limitations](#714-investigation-limitations)
8. [Keeping the Python and Go engines identical](#8-keeping-the-python-and-go-engines-identical)
9. [Security posture and limitations](#9-security-posture-and-limitations)
10. [Known issues](#10-known-issues)

---

## 1. System overview

ClaimShield AI connects two areas:

- **Healthcare claim validation**: an X12 837 claim (professional 837P or
  institutional 837I) is checked in layers and turned into a decision.
- **Cloud threat investigation**: cloud telemetry is linked to that claim, given a
  risk score with an explanation, and sealed into signed, tamper-evident evidence.

```mermaid
flowchart LR
    U[Browser] --> D[React dashboard<br/>Vite :5173 / :5174]
    D -->|/api proxy| G[.NET 10 gateway<br/>:5050 - optional]
    D -->|/api proxy| PY
    D -->|/api proxy| GO
    G -->|RISK_URL| PY[Python engine<br/>FastAPI :8000]
    G -->|RISK_URL| GO[Go engine<br/>net/http :8001]
    PY --> S[(samples/*.edi<br/>read per request)]
    GO --> S
    PY --> M1[(In-memory state<br/>events, incidents, bundles)]
    GO --> M2[(In-memory state<br/>events, incidents, bundles)]
    V[tools/verify_evidence.py] -. offline Ed25519 check .-> B[Evidence bundle JSON]
```

There are two interchangeable risk engines with the same HTTP contract. The dashboard
or gateway picks one through configuration. Each engine keeps its own in-memory state.

## 2. Components

| Component | Path | Technology | Default port | Responsibility |
|---|---|---|---|---|
| Dashboard | `frontend/` | React 19 + Vite 6 | 5173 | Four tabs: Guided Client Demo, Claims Intelligence, Threat Investigation, Forensic Evidence. `/api` and `/health` are proxied to `API_PROXY_TARGET`. |
| API gateway (optional) | `backend/ClaimShield.Api/` | .NET 10 minimal API | 5050 | Passes requests to the engine at `RISK_URL` (default `http://localhost:8000`) and returns its status code and body unchanged. CORS for `http://localhost:5173`. |
| Python engine | `python-risk/` | FastAPI, pydantic, `cryptography` | 8000 | Reference implementation of all rules, investigation and evidence. |
| Go engine | `go-risk/` | Go standard library | 8001 | Line-for-line port of the Python engine with the same API, results and signatures. |
| Samples | `samples/` | Synthetic `.edi` and `.json` | — | Read on every request, so edits appear without a rebuild. |
| Offline verifier | `tools/verify_evidence.py` | Python | — | Verifies an exported bundle with only a pinned public-key fingerprint. |
| Parity checker | `tools/compare_engines.py` | Python stdlib | — | Sends the same requests to both engines and compares the results. |
| Database design | `docs/schema.sql`, `infra/migrations/` | Azure SQL (design only) | — | Not connected; all runtime state is in memory. |

### Engine module map

| Responsibility | Python | Go |
|---|---|---|
| HTTP routes, request models, demo state | `api.py` | `internal/api/server.go`, `request.go` |
| Basic parse and claim risk score | `engine.py` | `internal/risk/engine.go` |
| HIPAA/CMS envelope preflight | `compliance.py` | `internal/risk/compliance.go` |
| Demo SNIP categories 2–7 | `demo_rules.py` | `internal/risk/demo_rules.go` |
| CMS/CGS 837P companion guide v10.0 | `cms_837p_cgs.py` | `internal/risk/cms_837p.go` |
| CMS/CGS 837I companion guide v10.0 | `cms_837i_cgs.py` | `internal/risk/cms_837i.go` |
| Workflow orchestration and final decision | `workflow.py` | `internal/risk/workflow.go` |
| Telemetry, correlation, scoring, what-if, evidence | `investigation.py` | `internal/risk/investigation.go` |
| Python-compatible parsing and canonical JSON | (built in) | `internal/risk/pyutil.go` |

### API surface

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Liveness (`{"status":"ok","version":"0.2.0"}`; Go adds `"engine":"go"`) |
| GET | `/api/v1/samples/837` | List available `.edi` samples |
| GET | `/api/v1/samples/837/{claimType}` | Fixed sample for `837P`, `837I`, `837D` |
| GET | `/api/v1/samples/837/file/{filename}` | A listed sample by file name |
| POST | `/api/v1/transactions/evaluate` | Basic parse and heuristic risk decision |
| POST | `/api/v1/compliance/837/evaluate` | HIPAA/CMS preflight report only |
| POST | `/api/v1/workflow/837/process` | Full layered validation and final decision |
| POST / GET | `/api/v1/telemetry/events` | Ingest or list telemetry for a tenant |
| POST | `/api/v1/incidents/correlate` | Link events to a claim and score cloud risk |
| GET | `/api/v1/incidents/{id}`, `/timeline` | Incident and time-ordered events |
| GET | `/api/v1/explanations/{id}` | Rule contributions behind the threat score |
| POST | `/api/v1/counterfactuals/{id}/simulate` | What-if: remove one signal |
| POST | `/api/v1/evidence/{incidentId}/bundles` | Create a signed, chained evidence bundle |
| GET | `/api/v1/evidence/{bundleId}` | Fetch a bundle |
| POST | `/api/v1/evidence/{bundleId}/verify` | Verify content and chain |
| GET | `/api/v1/evidence/public-key` | Ed25519 public key and fingerprint |
| GET | `/api/v1/demo/scenarios` | Guided demo scenarios |
| POST | `/api/v1/demo/run/{scenarioId}` | Run a full end-to-end scenario |
| POST | `/api/v1/demo/verify-tamper/{bundleId}` | Show that altered evidence fails verification |

## 3. Request flows

### 3.1 Claim workflow (Claims Intelligence → *Evaluate claim*)

```mermaid
sequenceDiagram
    participant UI as Dashboard
    participant E as Engine
    UI->>E: POST /workflow/837/process {edi, claimType, payerProfile, ...}
    E->>E: Request validation (§5.1)
    E->>E: Preflight - envelope and structure (§5.4)
    E->>E: Demo SNIP rules (§5.5)
    alt payerProfile = cms-837p-cgs and type 837P
        E->>E: CMS 837P companion guide (§5.6)
    else payerProfile = cms-837i-cgs and type 837I
        E->>E: CMS 837I companion guide (§5.7)
    end
    E->>E: Claim and line checks (§5.8)
    E->>E: Merge all findings, then decide (§6)
    E-->>UI: status, decision, findings[], claims[], events[], mappedClaims[]
```

The dashboard sends the `cms-837p-cgs` profile for professional claims. Each finding
carries `segmentIndex`, `claimIndex` and `lineIndex`, which the dashboard uses
(`x12FindingMap.js`) to highlight the matching segment in the EDI editor.

### 3.2 Guided demo (`POST /demo/run/{scenario}`)

```mermaid
flowchart TD
    A[Read samples/professional_837.edi] --> B[Take first CLM01 as claim ID]
    B --> C[Transaction evaluator §5.3<br/>prior IDs = claim ID for duplicate scenario]
    C --> D[Build telemetry event from scenario signals §5.9]
    D --> E[Correlate by tenant + claim ID]
    E --> F[Cloud threat score §5.10]
    F --> G[Ed25519-signed bundle, chained per tenant §5.12]
    G --> H[Verify content and chain]
    H --> I[Return claim, incident, evidence, verification, limitations]
```

| Scenario | Prior claim IDs | Signals | Expected outcome |
|---|---|---|---|
| `compromised-api` | the sample's own CLM01 | 165 API calls, 7 failed logins, unusual region | Claim QUARANTINE (score 0.75); cloud threat HIGH (0.90) |
| `legitimate` | none | 8 API calls, 0 failed logins | Claim ACCEPT; cloud threat LOW (0.05) |
| `credential-abuse` | none | 180 calls, 9 failed logins, unusual region, permission change | Claim ACCEPT; cloud threat HIGH (0.99, capped) |

### 3.3 Investigation and evidence

`POST /telemetry/events` → `POST /incidents/correlate` → `GET /explanations/{id}` →
`POST /counterfactuals/{id}/simulate` → `POST /evidence/{id}/bundles` →
`POST /evidence/{bundleId}/verify`. Each tenant's bundles form a hash chain: every new
bundle records the SHA-256 of that tenant's previous complete bundle.

[Section 7](#7-cloud-threat-investigation) describes this flow in full, with data
models, scoring examples and real request and response JSON.

## 4. Validation architecture

Validation runs in layers from coarse to specific. Each layer reports findings in the
same format, and the workflow merges them into **one** decision.

```mermaid
flowchart TD
    R[1 - API request validation<br/>types, required fields, allowed values] --> P
    P[2 - Preflight<br/>ISA envelope, delimiters, control numbers, counts, ICD-10 format] --> S
    S[3 - Demo SNIP rules<br/>diagnosis, line type, pointers, situational, code formats, demo payer] --> C
    C{4 - Payer profile} -->|cms-837p-cgs + 837P| CP[CMS 837P companion guide]
    C -->|cms-837i-cgs + 837I| CI[CMS 837I companion guide]
    C -->|other| W
    CP --> W
    CI --> W
    W[5 - Workflow claim/line checks<br/>LX, charges, balancing, duplicates, threshold] --> DEC
    DEC[6 - Decision<br/>any FAIL = REJECT / INVALID]
```

### 4.1 Finding format

| Field | Meaning |
|---|---|
| `ruleId` | Stable rule identifier, for example `CMS837P.2400.SV104` |
| `status` | `PASS`, `FAIL`, `WARN` or `NOT_EVALUATED` |
| `severity` | `ERROR` (FAIL), `WARNING` (WARN) or `INFO` |
| `level` | `INTERCHANGE`, `CLAIM` or `LINE` |
| `message` | Plain-language reason. It never echoes payload values, so no PHI appears |
| `segmentIndex` | Position of the segment in the split EDI (where applicable) |
| `claimIndex` / `claimId` | 1-based claim number and CLM01 |
| `lineIndex` | Service line (LX number or line position) |
| `loopId` | X12 loop, for example `2300` or `2400` (CMS rules) |
| `authority` / `source` / `snipCategory` | Origin of the rule |

**Statuses:**
- `FAIL` blocks the claim.
- `WARN` is advisory.
- `PASS` records a check that ran and passed.
- `NOT_EVALUATED` states openly what the demo **cannot** check, such as full TR3, code-set membership or enrollment.

## 5. Validation catalog

### 5.1 API request validation

Bodies are checked before any rule runs. Python uses pydantic models. Go uses
`internal/api/request.go`, which follows the same rules and the same FastAPI error
format.

| Endpoint | Field | Rule | Failure |
|---|---|---|---|
| all JSON POSTs | body | Must be a JSON object | 422 (`json_invalid` / `model_attributes_type`) |
| `transactions/evaluate` | `edi` | Required string | 422 `missing` |
| | `tenantId` | String, default `demo-payer` | 422 `string_type` |
| | `priorClaimIds` | List of strings, default `[]` | 422 `list_type` |
| `compliance/837/evaluate` | `edi` | Required string | 422 |
| | `claimType` | `null`, `837P` or `837I` | 422 `claimType must be 837P or 837I` |
| | `serviceDate` | Optional string (format checked by rule `ICD10.DATE`) | — |
| | `diagnosisCodes` | List of strings | 422 |
| | `payerProfile` | String, default `generic` | 422 |
| `workflow/837/process` | `edi` | Required string, at most 2,000,000 characters | 422 `Demo payload exceeds 2 MB limit` |
| | `claimType` | `null`, `837P` or `837I` (dental not implemented) | 422 `Current workflow supports 837P and 837I; dental is not implemented` |
| | `maxCharge` | Optional number ≥ 0 | 422 `greater_than_equal` |
| | `priorClaimIds` | List of strings | 422 |
| | `simulateHandoff` | Boolean, default `false` | 422 |
| | `tenantId` | String, default `demo-payer`; scopes the duplicate registry | 422 `string_type` |
| | `duplicateCheck` | `off` (default), `check` or `record` | 422 `literal_error` |
| `telemetry/events` | `tenantId`, `eventType`, `timestamp`, `principalId`, `resourceId` | Required strings | 422 |
| | `attributes` | Object, default `{}` | 422 |
| `telemetry/events` (GET) | `tenantId` query | Required | 422 |
| `incidents/correlate` | `tenantId` required; `transactionId` optional; `decision` object | | 422 |
| `counterfactuals/{id}/simulate` | `removeSignal` required string; `authorized` boolean | | 422 |
| ID routes | incident, bundle, scenario ID | Must exist | 404 `Incident not found` / `Bundle not found` / `Unknown synthetic scenario` |

Errors are returned as `{"detail": "..."}` or `{"detail": [{type, loc, msg}]}`.

### 5.2 X12 parsing conventions

Every rule module reads the interchange the same way:

| Item | Source |
|---|---|
| Element separator | Character 4 of the ISA (`edi[3]`) |
| Component separator | ISA16 (`edi[104]`) |
| Segment terminator | Character 106 (`edi[105]`) |
| Minimum length | 106 characters, starting with `ISA` |
| Segments | Split on the terminator; whitespace trimmed; empty segments dropped |

Positions count **characters**, not bytes. Segment indexes count every split piece,
including empty ones, except in the preflight (§5.4), which counts non-empty segments
only.

### 5.3 Transaction evaluator (`engine.py` / `engine.go`)

Used by `POST /transactions/evaluate` and by the guided demo. The input is trimmed first.

**Structural errors** (any error → `validation.status = FAILED`, action `REJECT`):

| Check | Error text |
|---|---|
| Starts with `ISA` and is ≥ 106 characters | `ISA envelope missing or too short` |
| Each of ISA, GS, ST, BHT, NM1, CLM, SE, GE, IEA is present | `Missing required segment: {tag}` |
| ST02 = SE02 | `ST02 and SE02 control numbers differ` |
| SE01 = number of segments from ST to SE inclusive | `SE01 segment count mismatch` |
| ST01 = `837` | `Not an X12 837 transaction` |
| CLM02 is a number | `CLM02 amount invalid` |

**Risk score** (heuristic, not trained AI):

| Signal | Condition | Adds |
|---|---|---|
| base | always | 0.10 |
| `DUPLICATE_CLAIM_ID` | CLM01 is in `priorClaimIds` | +0.65 |
| `HIGH_CLAIM_AMOUNT` | CLM02 > 10,000 | +0.20 |

The score is capped at 0.99 and rounded to 3 places. **Action:** `REJECT` if there are
any errors; otherwise `QUARANTINE` at ≥ 0.70, `REVIEW` at ≥ 0.30, and `ACCEPT` below
that. The audit block holds a SHA-256 of tenant, rule version, model version and action.

### 5.4 HIPAA/CMS preflight (`compliance.py` / `compliance.go`)

Rule set `cms-hipaa-preflight-2026.10.1`. It runs as the first layer of every workflow
call and on its own at `/compliance/837/evaluate`.

| Rule ID | Condition for FAIL (unless noted) | Severity |
|---|---|---|
| `X12.ISA` | Payload does not start with ISA or is shorter than 106 characters (stops evaluation) | ERROR |
| `X12.DELIMITERS` | Element separator is newline, CR or space; terminator is newline or CR; or both are the same (stops evaluation) | ERROR |
| `X12.REQUIRED.{ISA,GS,ST,BHT,CLM,SE,GE,IEA}` | Segment missing | ERROR |
| `X12.ST01` | ST01 ≠ `837` | ERROR |
| `X12.IMPLEMENTATION` | Type cannot be identified, or ST03 does not match it (837P → `005010X222A1`, 837I → `005010X223A2`). **PASS** when it matches | ERROR / INFO |
| `X12.GS01` | GS01 ≠ `HC` | ERROR |
| `X12.SE01` | SE01 is not the ST..SE segment count | ERROR |
| `X12.STSE.CONTROL` | ST02 ≠ SE02 | ERROR |
| `X12.GSGE.CONTROL` | GS06 ≠ GE02 | ERROR |
| `X12.ISAIEA.CONTROL` | ISA13 ≠ IEA02 | ERROR |
| `X12.GE01` | GE01 ≠ number of ST segments | ERROR |
| `X12.IEA01` | IEA01 ≠ number of GS segments | ERROR |
| `837.CLM01` | A CLM has no claim identifier | ERROR |
| `837.CLM02` | CLM02 missing, not a number, or negative | ERROR |
| `837.SERVICE.LINE` | **WARN**: no SV1 (837P) or SV2 (837I) anywhere | WARNING |
| `ICD10.FY2027` | **PASS**: service date on or after 2026-10-01 | INFO |
| `ICD10.DATE` | FAIL if the date is not `YYYY-MM-DD`; PASS if before FY2027; NOT_EVALUATED if no date was supplied | ERROR / INFO |
| `ICD10.FORMAT` | Diagnosis code does not match `^[A-TV-Z][0-9][0-9AB](\.?[0-9A-Z]{1,4})?$` | ERROR |
| `ICD10.MEMBERSHIP` | NOT_EVALUATED: no official code set is loaded | INFO |
| `X12.TR3` | NOT_EVALUATED: full TR3 needs a licensed implementation | INFO |
| `CMS.PAYER` | NOT_EVALUATED: payer/MAC companion-guide edits are not run in this layer | INFO |
| `HIPAA.SECURITY` | NOT_EVALUATED: cannot be certified from a payload | INFO |

The report also includes `payloadSha256`, `certification: false` and a summary with
counts by status.

### 5.5 Demo SNIP rules (`demo_rules.py` / `demo_rules.go`)

These are original, transparent rules grouped by SNIP-style category. They are **not**
certified SNIP. A claim's segments run from its CLM to the next CLM (envelope segments
excluded), and a line runs from LX to the next LX.

| Rule ID | Cat. | Level | Condition | Status |
|---|---|---|---|---|
| `DEMO.CLAIM.DIAGNOSIS_PRESENT` | 2 | CLAIM | Claim has no HI segment | FAIL |
| `DEMO.I.CLAIM.CL1` | 4 | CLAIM | 837I claim has no CL1 | FAIL |
| `DEMO.I.CLAIM.STATEMENT_DATES` | 4 | CLAIM | 837I claim has no `DTP*434` | FAIL |
| `DEMO.P.CLAIM.DIAGNOSIS` | 4 | CLAIM | 837P claim has HI | PASS |
| `DEMO.CODE.ICD10_FORMAT` | 5 | CLAIM | Each `ABK`/`ABF` code in HI must match `^[A-TV-Z][0-9][0-9AB][0-9A-Z]{0,4}$` (dots removed) | PASS / FAIL |
| `DEMO.REL.LINE_TYPE` | 3 | LINE | First service segment on the line must be SV1 (837P) or SV2 (837I) | PASS / FAIL |
| `DEMO.SITUATIONAL.SERVICE_DATE` | 4 | LINE | Line has `DTP*472` (otherwise WARN) | PASS / WARN |
| `DEMO.CODE.PROCEDURE_FORMAT` | 5 | LINE | SV101 starts with `HC:` followed by a code | PASS / FAIL |
| `DEMO.CODE.REVENUE_FORMAT` | 5 | LINE | SV201 is exactly four digits | PASS / FAIL |
| `DEMO.REL.DIAGNOSIS_POINTER` | 3 | LINE | If SV107 is present: HI diagnoses exist and every pointer is 1..number of diagnoses | PASS / FAIL |
| `DEMO.PAYER.POS_11` | 6 | CLAIM | *demo-professional only*: CLM05-1 (place of service) = `11` | PASS / FAIL |
| `DEMO.PAYER.MAX_CHARGE` | 6 | CLAIM | *demo-professional only*: CLM02 ≤ 500 | PASS / FAIL |
| `DEMO.PARTNER.SENDER_MATCH` | 7 | INTERCHANGE | *demo-professional only*: GS02 = ISA06 | PASS / FAIL |
| `DEMO.PARTNER.RECEIVER_MATCH` | 7 | INTERCHANGE | *demo-professional only*: GS03 = ISA08 | PASS / FAIL |
| `DEMO.PARTNER.ENVELOPE` | 7 | INTERCHANGE | *demo-professional only*: ISA/GS too short to compare | FAIL |

**Coverage reported:**

| Category | Status |
|---|---|
| 1 | PARTIAL |
| 2 | PARTIAL |
| 3 | DEMO_EXECUTED |
| 4 | DEMO_EXECUTED |
| 5 | FORMAT_ONLY |
| 6 | DEMO_EXECUTED only with `demo-professional`; NOT_EVALUATED otherwise |
| 7 | DEMO_EXECUTED only with `demo-professional`; NOT_EVALUATED otherwise |

### 5.6 CMS/CGS 837P companion guide (`cms_837p_cgs.py` / `cms_837p.go`)

**Profile:** `cms-837p-cgs`. **Authority:** *CMS/CGS Medicare FFS 837P Companion Guide v10.0 (August 2026)*.
**Runs when:** type is 837P and `payerProfile = cms-837p-cgs`.
**Rule prefix:** `CMS837P.`. "Future" means after today's date.

**Interchange and transaction**

| Rule | FAIL when |
|---|---|
| `ISA` | ISA envelope cannot be parsed |
| `ISA01`, `ISA03` | ≠ `00` |
| `ISA02` | not exactly ten blanks |
| `ISA05`, `ISA07` | not `27` or `ZZ` |
| `ISA14` | ≠ `1` |
| `GS08`, `ST03` | ≠ `005010X222A1` |
| `BHT02` | ≠ `00` |
| `BHT06` | ≠ `CH` |
| `SENDER.GS` / `RECEIVER.GS` | ISA06 ≠ GS02 / ISA08 ≠ GS03 |
| `RECEIVER.MAC` | ISA08 is not a CGS MAC contract: 15202, 15102, 15004, 15201, 15101 |
| `GS04` | Not a valid `CCYYMMDD` date, or in the future |
| `ST02.UNIQUE` | ST02 repeated within the interchange |
| `GS.MULTIPLE` | More than one GS group per ISA |
| `2000C` | Patient HL (HL03 = 23) present; Medicare requires subscriber = patient |
| `2000A.CUR` | Foreign currency CUR segment present |

**Submitter, receiver, subscriber and payer (loops 1000A–2010BB)**

| Rule | FAIL when |
|---|---|
| `2000B.HL04` | Subscriber HL04 ≠ `0` |
| `1000A.NM109` / `1000B.NM109` | Submitter NM109 ≠ ISA06 / receiver NM109 ≠ ISA08 |
| `2010BA.NM102` / `NM108` | Subscriber NM102 ≠ `1` / NM108 ≠ `MI` |
| `2010BA.MBI` | NM109 is not an 11-character Medicare Beneficiary Identifier |
| `2010BB.NM108` | Payer NM108 ≠ `PI` |
| `NM105` | NM105 supplied but does not start with a letter |
| `2010AA.ZIP4`, `2310C.ZIP4` | N403 is exactly 5 digits (guide says use the `9998` extension) |
| `2010AA.REF` | Billing-provider REF present |
| `2010BA.REF.SY` | Subscriber `REF*SY` present |
| `2010BB.REF` | Payer secondary REF present |
| `2010BA.DMG02` | Subscriber date of birth in the future |
| `2000B.SBR01` / `SBR02` / `SBR09` | SBR01 not `P`/`S`; SBR02 ≠ `18`; SBR09 ≠ `MB` |

**Claim (2300) and other payer (2320)**

| Rule | Condition |
|---|---|
| `2300.CLM01` | **WARN** if CLM01 is longer than 20 characters (Medicare keeps only 20) |
| `2300.CLM02` | Not between 0 and 99,999.99, or more than 2 decimals |
| `2300.CLM05-3` | Claim frequency ≠ `1` (original) |
| `2300.CLM02.BALANCE` | Medicare primary and CLM02 ≠ sum of SV102 |
| `2300.CN1` / `2400.CN1` | CN1 contract segment present |
| `2300.DTP435` | A line has POS 21, 51 or 61 but there is no claim-level `DTP*435` |
| `2320.SBR09` | Other-payer SBR09 is `MA` or `MB` |
| `2320.SBR.P` | Secondary claim without a 2320 SBR whose SBR01 = `P` |
| `2320.AMT.D` | Secondary claim without 2320 `AMT*D` |
| `2320.CAS` | CAS in 2320 while Medicare is primary |
| `PWK02` | Attachment transport not `BM`, `FX`, `EL` or `FT` |
| `DTP.FUTURE` | D8 date in the future for qualifiers 431, 454, 453, 439, 484, 455, 471, 304, 435, 096, 050, 573, 472, 607, 463 |

**Service line (2400) and drug (2410)**

| Rule | FAIL when |
|---|---|
| `2400.SV101` | SV101-1 ≠ `HC` |
| `2400.SV102` | Charge ≤ 0, > 99,999.99, or more than 2 decimals |
| `2400.SV103` | Unit ≠ `MJ` with an anesthesia modifier (AA, AD, QK, QS, QX, QY, QZ), or ≠ `UN` otherwise |
| `2400.SV104` | Quantity ≤ 0, > 9,999.9, or more than 1 decimal |
| `2400.HCP` | HCP repricing segment present |
| `2410.LIN02` / `LIN03` | NDC qualifier ≠ `N4` / NDC not exactly 11 digits |
| `2410.CTP04` | NDC units ≤ 0, > 9,999,999.999, or more than 3 decimals |
| `2410.REF.XZ` | Modifier `J1` on the line without `REF*XZ` (prescription number) |

**Always NOT_EVALUATED:**
- `TRADING_PARTNER.ENROLLMENT`
- `CODESET.MEMBERSHIP`
- `TR3.COMPLETE`
- `DME.SPECIALIZED` (Part B line of business)

### 5.7 CMS/CGS 837I companion guide (`cms_837i_cgs.py` / `cms_837i.go`)

**Profile:** `cms-837i-cgs`. **Authority:** *CMS/CGS Medicare FFS 837I Companion Guide v10.0 (August 2026)*.
**Runs when:** type is 837I and `payerProfile = cms-837i-cgs`.
**Rule prefix:** `CMS837I.`.

**Interchange and transaction**

| Rule | Condition |
|---|---|
| `ISA` | ISA envelope cannot be parsed |
| `ISA01`, `ISA03` | ≠ `00` |
| `ISA14` | ≠ `1` |
| `GS08` | ≠ `005010X223A2` (see [Known issues](#10-known-issues)) |
| `BHT02` | ≠ `00` |
| `BHT06` | ≠ `CH` |
| `ISA02` | Not exactly ten blanks |
| `ISA04` | **WARN** if not ten blanks |
| `ISA05`, `ISA07` | Not `28` or `ZZ` |
| `SENDER.GS` / `RECEIVER.GS` | ISA06 ≠ GS02 / ISA08 ≠ GS03 |
| `RECEIVER.MAC` | ISA08 not 15201, 15101 or 15004 |
| `GS04` | Invalid or future date |
| `ST02` | Not a positive number |
| `ST02.UNIQUE` | Repeated |
| `SE02` | Not greater than zero |
| `2000C` | Patient HL present |
| `2000A.CUR` | CUR present |

**Parties, subscriber and claim**

| Rule | Condition |
|---|---|
| `1000A.SUBMITTER` / `1000B.RECEIVER` | NM109 ≠ ISA06 / ISA08 |
| `2010BA.NM102` / `NM108` / `MBI` | ≠ `1` / ≠ `MI` / invalid MBI format |
| `2010BB.NM108` | ≠ `PI` |
| `NM105` | Supplied but does not start with a letter |
| `2010AA.ZIP4`, `2310E.ZIP4` | 5-digit ZIP without the `9998` extension |
| `2000B.SBR01` / `SBR02` / `SBR09` | SBR01 not `P`/`S`/`T`; SBR02 ≠ `18`; SBR09 ≠ `MA` |
| `2320.SBR09` | Other-payer SBR09 is `MA` or `MB` |
| `2320.SBR01.UNIQUE` | Two 2320 SBR01 values are the same |
| `2320.AMT.D` | Secondary claim without `AMT*D` |
| `2320.CAS` | CAS while Medicare is primary |
| `2010BA.DOB` | Subscriber birth date in the future |
| `2010BA.REF.SY`, `2010BB.REF`, `2310F.REF` | These REF segments are not accepted |
| `CLM01.TRUNCATION` | **WARN** if longer than 20 characters |
| `CLM02.BALANCE` | Medicare primary and CLM02 ≠ sum of SV203 |
| `2300.CN1` | CN1 present |
| `2300.PWK02` | Transport not `BM`, `FX`, `FT` or `EL` |

**Service line and drug**

| Rule | FAIL when |
|---|---|
| `2400.LX01` | LX01 is not an integer from 1 to 449 |
| `2400.LINE_LIMIT` | More than 449 lines |
| `2400.SV202` | SV202-1 not `HC` or `HP` |
| `2400.SV203` | Charge ≤ 0 or more than 2 decimals |
| `2400.SV205` | Units ≤ 0, > 999,999.9, or more than 1 decimal |
| `2410.LIN03` | NDC not 11 digits |
| `2410.CTP04` | Units ≤ 0, > 9,999,999.999, or more than 3 decimals |
| `DATE.FUTURE` | D8 date in the future for qualifiers 472, 435, 096, 050, 573 |

**Always NOT_EVALUATED:**
- `TRADING_PARTNER.ENROLLMENT`
- `CODESET.MEMBERSHIP`
- `TR3.COMPLETE`

### 5.8 Workflow claim and line checks (`workflow.py` / `workflow.go`)

After the layers above, the workflow builds claims from CLM segments and lines from
LX/SV1/SV2/SV3, then checks:

| Rule ID | Level | FAIL when |
|---|---|---|
| `CLAIM.ID` | CLAIM | CLM01 empty |
| `CLINICAL.DUPLICATE` | CLAIM | CLM01 is in `priorClaimIds` |
| `CLAIM.LINES` | CLAIM | Claim has no service lines |
| `CLAIM.CHARGE` | CLAIM | CLM02 is not a non-negative decimal |
| `BUSINESS.MAX_CHARGE` | CLAIM | `maxCharge` given and CLM02 > `maxCharge` |
| `CLAIM.LINE_TOTAL` | CLAIM | CLM02 ≠ exact decimal sum of line charges (all lines valid) |
| `LINE.LX` | LINE | Service segment without a preceding LX, or LX01 not numeric |
| `LINE.TYPE` | LINE | Service segment does not match the type (837P→SV1, 837I→SV2, 837D→SV3) |
| `LINE.CHARGE` | LINE | Line charge (SV102 / SV203 / SV302) missing, invalid or negative |

Money is compared with exact decimals, never binary floating point, in both engines.

#### Duplicate file and claim checks (`dedup.py` / `dedup.go`, `internal/registry`)

Every claim in the workflow result carries a `fingerprint`: HMAC-SHA-256, keyed by
`CLAIMSHIELD_DEDUP_KEY`, over a canonical JSON form of the claim's key fields:

- claim type, billing provider NPI (2010AA), subscriber member ID (2010BA), patient name (2010CA) and date of birth
- claim-level service or statement date, and CLM02 with trailing zeros removed (`150.00` → `150`)
- each service line as service date, revenue code, procedure qualifier and code, **sorted** modifiers, units and charge; the lines are then sorted

CLM01 is left out, because a resubmitted duplicate often has a new patient control
number. Sorting lines and modifiers means reordering them does not hide a duplicate.
The registry stores only the HMAC, never PHI.

The `duplicateCheck` request field selects what happens:

| Mode | Registry access | Recorded |
|---|---|---|
| `off` (default) | None. The registry file is not even opened | No |
| `check` | Indexed lookups only | No |
| `record` | Lookups and inserts in one `BEGIN IMMEDIATE` transaction, so two copies sent at the same moment cannot both pass | Only when the decision is not `REJECT`, so a corrected resubmission of a rejected file is not flagged |

| Rule ID | Level | Status |
|---|---|---|
| `X12.DUPLICATE.INTERCHANGE` | INTERCHANGE | FAIL when the tenant already received ISA05:ISA06, ISA07:ISA08 and ISA13; PASS otherwise; NOT_EVALUATED without ISA13 |
| `CLAIM.DUPLICATE.EXACT` | CLAIM | FAIL when the fingerprint was already received (names the earlier CLM01 and ISA13) or appears earlier in the same file; NOT_EVALUATED for CLM05-3 = `7` or `8` (replacement or void) |

The response's `duplicateCheck` object reports `mode`, `interchange`,
`duplicateInterchange`, `duplicateClaims` and `recorded`.

The registry is a SQLite file at `CLAIMSHIELD_DEDUP_DB` (default
`claimshield-dedup.sqlite` in the working folder), with tables `interchange_registry`
and `claim_fingerprint`, both keyed by tenant. Both engines use the same schema. Each
lookup is a primary-key or unique-index probe, so its cost does not grow noticeably
with millions of rows; a file's claims are looked up in batches of 500. The Go engine
uses `ncruces/go-sqlite3` (SQLite compiled to WebAssembly), so it still builds with
`CGO_ENABLED=0`. `claim_fingerprint` keeps an integer `id` so a later sqlite-vec
`vec0` table for near-duplicate search can share its rowid.

In the dashboard, **Claims Intelligence → Duplicate file check** sets the mode
(default Off) for tenant `demo-payer`, and the results show a duplicate-check summary.
Interchange findings highlight the ISA segment and claim findings the CLM segment. Only
files that pass every other check are recorded, so use a `*_cms_cgs_pass.edi` sample to
see a resend rejected.

Limits: these checks catch exact duplicates only. A claim with a changed date,
modifier or charge gets a different fingerprint; near-duplicate search is the next
phase. The default HMAC key is for demonstration only.

### 5.9 Telemetry validation

Sections 5.9–5.12 list the investigation checks as rules. [Section 7](#7-cloud-threat-investigation)
explains how they fit together, with worked examples.

`normalize_event` / `NormalizeEvent`:

| Check | Failure (422) |
|---|---|
| `tenantId`, `eventType`, `timestamp`, `principalId`, `resourceId` are non-empty | `Missing telemetry fields: ...` |
| `timestamp` is ISO 8601 (`Z` accepted) | `Invalid isoformat string: '...'` |
| `timestamp` has a time-zone offset | `timestamp must have timezone` |

The event is then normalized:
- The timestamp is converted to UTC.
- Only these attributes are kept: `claimId`, `transactionId`, `ipCategory`,
  `apiCallCount`, `failedLogins`, `unusualRegion`, `permissionChange`.
- `eventId` is the first 24 hex characters of the SHA-256 of the canonical event, so
  the same event always gets the same ID.

**Correlation** links an event only when its `tenantId` matches **and** its
`claimId` or `transactionId` equals the claim. This is an explicit identifier match,
not proof of cause. Events from other tenants are never linked.

### 5.10 Cloud threat scoring

| Contribution | Condition (any linked event) | Weight |
|---|---|---|
| `unusual_region` | `unusualRegion` is truthy | 0.30 |
| `high_api_velocity` | `apiCallCount` > 100 | 0.35 |
| `failed_logins` | `failedLogins` ≥ 5 | 0.20 |
| `permission_change` | `permissionChange` is truthy | 0.25 |

**Score** = 0.05 + sum of weights, capped at 0.99 and rounded to 3 places.
**Label:** `HIGH` at ≥ 0.70, `MEDIUM` at ≥ 0.30, otherwise `LOW`.
This is a transparent rule score; it does not use SHAP or LIME.

### 5.11 What-if (counterfactual) validation

| Check | Failure (422) |
|---|---|
| `removeSignal` is one of the four contribution names | `Unsupported counterfactual` |
| `authorized` is true | `Counterfactual requires authorized policy feasibility confirmation` |

The result is `after = max(0.05, before − weight)`, marked `simulationOnly: true`.
Nothing is changed.

### 5.12 Evidence bundle verification

**Building a bundle:**
- **Merkle tree:** the leaves are each linked event, the risk explanation and the
  claim decision, each hashed with SHA-256 over canonical JSON. Nodes are
  `SHA-256(0x01 ‖ left ‖ right)`, and the last node is duplicated on odd levels.
- **Signature:** the canonical payload is signed with Ed25519. The key is
  software-only and generated once per engine process.
- **Bundle ID:** `EVB-` followed by the first 16 hex characters of the payload digest.
- **Chain:** `previousBundleHash` is the SHA-256 of the tenant's previous **complete**
  bundle.

**Verification** passes only if **all** of these hold:

| # | Check |
|---|---|
| 1 | `publicKey` is strict base64 and decodes to 32 bytes |
| 2 | If a trusted key is pinned, the embedded key equals it |
| 3 | `publicKeyFingerprint` = SHA-256 of the key |
| 4 | Ed25519 signature is valid over the canonical payload |
| 5 | `bundleId` matches the payload digest |
| 6 | Recomputed Merkle provenance equals the stored provenance |
| 7 | With a predecessor: the predecessor verifies, belongs to the same tenant, and its full-bundle hash equals `previousBundleHash` |
| 8 | Without a predecessor: `previousBundleHash` is null or a 64-character hash (chain marked unverified) |

`/evidence/{id}/verify` returns `contentValid`, `chainValid` and `valid` (both).
`/demo/verify-tamper/{id}` sets the explanation score to 0 on a copy and shows that
the original verifies and the altered copy does not.

**Offline check:**

```
python tools/verify_evidence.py bundle.json --public-key-fingerprint <hex> [--previous-bundle prev.json]
```

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | VALID |
| 1 | INVALID |
| 2 | PARTIAL (chain not checked) |

It accepts bundles from either engine.

### 5.13 Sample file access

| Check | Behavior |
|---|---|
| Only regular `.edi` files directly in `samples/` are listed | Subfolders, symbolic links and other file types are ignored |
| `/samples/837/file/{name}` serves only a listed file name | Anything else (including `../` paths): 404 `EDI sample not found` |
| Claim type of a sample | Taken from the ST03 implementation version, then from the file name |
| Responses | `Cache-Control: no-store`; files are re-read on every request |

## 6. Decision and status model

| Output | Values | Rule |
|---|---|---|
| `validation.status` | `INVALID` / `VALID_WITH_LIMITATIONS` | INVALID if **any** merged finding is FAIL |
| `decision.action` | `REJECT` / `PREFLIGHT_PASS_INCOMPLETE` | Follows `validation.status` |
| `decision.reason` | text | First five FAIL messages joined, or the limitations notice |
| `status` | `REJECTED_PREFLIGHT` / `PREFLIGHT_PASS_INCOMPLETE` | Overall workflow status |
| `mappedClaims` | list | Filled only when not failed (demo adjudication mapping) |
| `acknowledgements` | TA1/999/277CA = `NOT_GENERATED` | Real acknowledgements are never produced |

**Workflow event trail:**

| Stage | Possible statuses |
|---|---|
| Original Claim Received | COMPLETED |
| HIPAA Preflight (SNIP 1–5) | FAILED / DEMO_CHECKS_EXECUTED |
| Extended Checks (SNIP 6–7) | FAILED / DEMO_CHECKS_EXECUTED |
| Business Rules Applied | FAILED / COMPLETED |
| Transformation to Adjudication Format | BLOCKED / DEMO_MAPPED |
| Submitted to Adjudication System | BLOCKED / SIMULATED / NOT_SUBMITTED |
| Rejection Acknowledgement | NOT_SENT |
| Completed / End State | REQUIRES_CORRECTION / PREFLIGHT_COMPLETE |

The transaction evaluator (§5.3) has its own simpler model:
`ACCEPT` / `REVIEW` / `QUARANTINE` / `REJECT`. QUARANTINE is a **recommendation only**;
no traffic is routed.

## 7. Cloud threat investigation

### 7.1 Purpose and scope

Cloud threat investigation answers one question about a claim: **was the claim
submitted alongside suspicious cloud activity, and can we prove what we concluded?**

It does this in six steps:

1. Take cloud telemetry (API access, login failures, permission changes and so on).
2. Normalize each event and give it a stable ID.
3. Link events to a claim by tenant and claim identifier.
4. Score the linked activity with transparent rules and explain every point of the score.
5. Let an analyst preview how the score changes if one signal is removed.
6. Seal the events, score and claim decision into a signed, hash-chained evidence
   bundle that anyone can verify with only the public key.

The same logic runs in both engines (`investigation.py` and `investigation.go`), and
they produce identical event IDs, incident IDs, scores and Merkle roots.

> **What this is not:** production threat detection. There are no trained models, no
> SHAP/LIME, no live cloud log connectors, no enforcement and no hardware-backed
> signing. See [7.14](#714-investigation-limitations).

### 7.2 Data model

```mermaid
erDiagram
    TELEMETRY_EVENT }o--o{ INCIDENT : "linked by tenant + claim ID"
    INCIDENT ||--|| THREAT_ASSESSMENT : "cloudThreat"
    INCIDENT ||--o{ WHAT_IF_RESULT : "simulated (not stored)"
    INCIDENT ||--o{ EVIDENCE_BUNDLE : "sealed into"
    EVIDENCE_BUNDLE ||--o| EVIDENCE_BUNDLE : "previousBundleHash (same tenant)"
```

**Telemetry event** (normalized)

| Field | Type | Notes |
|---|---|---|
| `eventId` | string (24 hex) | First 24 hex characters of SHA-256 over the canonical event (all fields below except `eventId`) |
| `tenantId` | string | Required, non-empty. The isolation boundary for correlation |
| `eventType` | string | Required, for example `API_ACCESS` |
| `timestamp` | string | Required. Converted to UTC ISO 8601, for example `2026-10-10T12:00:00+00:00` |
| `principalId` | string | Required. Who acted (service account, user) |
| `resourceId` | string | Required. What was acted on |
| `attributes` | object | Only allowed keys are kept ([7.4](#74-step-1-telemetry-ingestion)) |

**Incident**

| Field | Type | Notes |
|---|---|---|
| `incidentId` | string | `INC-` + first 12 hex characters (upper case) of SHA-256 over `{tenant, claim, event IDs}` |
| `tenantId` | string | From the correlation request |
| `transactionId` | string or null | The claim identifier (CLM01) |
| `linkedEvents` | list of events | Events that matched, in ingestion order |
| `cloudThreat` | threat assessment | See below |
| `claimDecision` | object | The claim decision supplied by the caller, for example `{"action":"QUARANTINE"}` |
| `correlationBasis` | string | Always `explicit tenant and claim identifier match; not causal proof` |

**Threat assessment** (`cloudThreat`, also returned by `/explanations/{id}`)

| Field | Type | Notes |
|---|---|---|
| `score` | number 0.05–0.99 | Rounded to 3 decimals |
| `label` | `LOW` / `MEDIUM` / `HIGH` | Bands in [7.6](#76-step-3-threat-scoring-and-explanation) |
| `featureContributions` | object | Each signal that fired, with its weight |
| `modelId` | string | `transparent-rule-demo-v0.2` |
| `explanation` | string | Signals in plain language, plus a note that the score is rule-based |

**What-if result**: `removedSignal`, `before`, `after`, `feasibility`
(`caller-attested only; no permission-graph solver`) and `simulationOnly: true`.

**Evidence bundle**: `bundleId`, `payload` (incident data, Merkle provenance,
explanation, chain link, `issuedAt`, `signingMode`), `signature`, `publicKey`,
`publicKeyFingerprint` and `verificationAlgorithm`. See [7.9](#79-step-6-forensic-evidence).

### 7.3 Lifecycle

```mermaid
sequenceDiagram
    participant Src as Telemetry source
    participant E as Engine
    participant A as Analyst / dashboard
    participant V as Offline verifier
    Src->>E: POST /telemetry/events (raw event)
    E-->>Src: normalized event + eventId
    A->>E: POST /incidents/correlate {tenantId, transactionId, decision}
    E->>E: match events by tenant + claim ID
    E->>E: score signals, build explanation
    E-->>A: incident (linkedEvents, cloudThreat)
    A->>E: GET /incidents/{id}/timeline
    A->>E: GET /explanations/{id}
    A->>E: POST /counterfactuals/{id}/simulate {removeSignal, authorized}
    E-->>A: before / after (nothing changed)
    A->>E: POST /evidence/{incidentId}/bundles
    E->>E: Merkle tree, Ed25519 signature, link to tenant's previous bundle
    E-->>A: evidence bundle
    A->>E: POST /evidence/{bundleId}/verify
    E-->>A: contentValid, chainValid, valid
    A->>V: exported bundle + trusted key fingerprint
    V-->>A: VALID / PARTIAL / INVALID
```

### 7.4 Step 1: telemetry ingestion

`POST /api/v1/telemetry/events` validates the event, normalizes it and stores it.

**Validation:** see [5.1](#51-api-request-validation) for request types and
[5.9](#59-telemetry-validation) for the field and timestamp rules. Any failure
returns 422 and stores nothing.

**Normalization:**

| Step | Rule | Example |
|---|---|---|
| Timestamp | `Z` becomes `+00:00`; converted to UTC; microseconds kept when non-zero | `2026-10-10T08:15:30.25-04:00` → `2026-10-10T12:15:30.250000+00:00` |
| Attributes | Unknown keys are dropped | `sourceIp` is removed |
| Event ID | SHA-256 over canonical JSON (sorted keys, no spaces), first 24 hex characters | `9d15513c8048e5e6e960af5c` |

**Allowed attributes:**

| Attribute | Used by scoring | Meaning |
|---|---|---|
| `claimId` | No (correlation) | Claim identifier (CLM01) this activity relates to |
| `transactionId` | No (correlation) | Alternative identifier for the claim |
| `apiCallCount` | Yes: `high_api_velocity` when > 100 | API calls in the observed window |
| `failedLogins` | Yes: `failed_logins` when ≥ 5 | Failed authentication attempts |
| `unusualRegion` | Yes: `unusual_region` when truthy | Access from an unexpected region |
| `permissionChange` | Yes: `permission_change` when truthy | Role or permission was modified |
| `ipCategory` | No | Stored for context only |

Send counts as JSON numbers and flags as JSON booleans. A non-empty **string** counts
as true for a flag, so `"false"` would trigger the signal. A count sent as a string is
handled differently by the two engines (see [Known issues](#10-known-issues)).

**Same event, same ID:** an event is identified by its content. Posting the same
event again, even with the same instant written in a different time zone, gives the
same `eventId` and replaces the stored copy instead of adding a duplicate.

**Listing:** `GET /api/v1/telemetry/events?tenantId=...` returns that tenant's events
in ingestion order. `tenantId` is required.

### 7.5 Step 2: correlation into an incident

`POST /api/v1/incidents/correlate` with `{tenantId, transactionId, decision}`.

**Matching rule.** An event is linked only when **both** of these hold:

1. `event.tenantId` equals the requested `tenantId` (exact string match), and
2. `event.attributes.claimId` **or** `event.attributes.transactionId` equals the
   requested `transactionId`.

```mermaid
flowchart LR
    E[All stored events] --> T{Same tenantId?}
    T -- no --> X[Ignored]
    T -- yes --> C{claimId or transactionId<br/>= requested claim?}
    C -- no --> X
    C -- yes --> L[Linked event]
    L --> S[Threat score over linked events only]
```

**Behavior to know:**

| Situation | Result |
|---|---|
| Events exist for the claim, but under another tenant | Not linked. The incident has no events and scores LOW (0.05). Tenants never see each other's activity |
| No matching events at all | An incident is still created, with `linkedEvents: []` and score 0.05 |
| `transactionId` omitted or null | Links that tenant's events that carry **neither** `claimId` nor `transactionId` |
| Same tenant, claim and events correlated again | Same `incidentId`. The stored incident is replaced; the decision is not part of the ID, so a new decision overwrites the old one |
| New event added, then correlated again | New `incidentId`, because the set of event IDs changed |

The link is an **explicit identifier match, not proof of cause**. The
`correlationBasis` field says so on every incident.

### 7.6 Step 3: threat scoring and explanation

Scoring looks only at the incident's linked events. A signal fires if **any** linked
event meets its condition, and each signal counts once, however many events trigger it.

```
score = round( min(0.99, 0.05 + sum of fired weights), 3 )
```

| Signal | Condition | Weight |
|---|---|---|
| `unusual_region` | `unusualRegion` truthy | 0.30 |
| `high_api_velocity` | `apiCallCount` > 100 | 0.35 |
| `failed_logins` | `failedLogins` ≥ 5 | 0.20 |
| `permission_change` | `permissionChange` truthy | 0.25 |

| Label | Score range |
|---|---|
| `LOW` | below 0.30 |
| `MEDIUM` | 0.30 to below 0.70 |
| `HIGH` | 0.70 and above |

**Worked examples:**

| Case | Signals fired | Calculation | Score | Label |
|---|---|---|---|---|
| No linked events / `legitimate` demo | none | 0.05 | 0.05 | LOW |
| Only 120 API calls | high_api_velocity | 0.05 + 0.35 | 0.40 | MEDIUM |
| Unusual region + 6 failed logins | unusual_region, failed_logins | 0.05 + 0.30 + 0.20 | 0.55 | MEDIUM |
| `compromised-api` demo (165 calls, 7 failures, unusual region) | 3 signals | 0.05 + 0.30 + 0.35 + 0.20 | 0.90 | HIGH |
| `credential-abuse` demo (all four) | 4 signals | 0.05 + 1.10 = 1.15, capped | 0.99 | HIGH |

**Explanation.** `featureContributions` lists each fired signal and its weight, in
the fixed order of the table above. The dashboard draws these as bars. The
`explanation` text names the same signals, for example *"Risk indicators:
unusual_region, high_api_velocity. This is a rule-based demonstration, not
SHAP/LIME."* Because the score is a simple sum, the contributions explain it exactly:
0.05 plus the listed weights, capped at 0.99.

### 7.7 Step 4: timeline

`GET /api/v1/incidents/{id}/timeline` returns the linked events sorted by their
normalized UTC timestamp, oldest first. Because every timestamp is in the same UTC
format, sorting the text gives true time order. Events with equal timestamps keep
their ingestion order.

### 7.8 Step 5: what-if simulation

`POST /api/v1/counterfactuals/{id}/simulate` with `{"removeSignal": "...", "authorized": true}`.

```
after = round( max(0.05, before − weight of removed signal), 3 )
```

| Rule | Detail |
|---|---|
| Allowed signals | `high_api_velocity`, `unusual_region`, `failed_logins`, `permission_change`; anything else → 422 `Unsupported counterfactual` |
| Authorization | `authorized` must be true; otherwise 422. The caller vouches that the change is feasible, and nothing checks it (no permission-graph solver) |
| Signal that did not fire | Weight is 0, so `after` equals `before` |
| Side effects | None. The incident, score and evidence are unchanged; `simulationOnly: true` |

**Cap caveat:** the weight is subtracted from the **capped** score. In the
`credential-abuse` case, removing `high_api_velocity` gives 0.99 − 0.35 = **0.64**.
Re-scoring without that signal would give 0.05 + 0.75 = **0.80**. Treat the preview
as a lower bound when the score is capped. See [Known issues](#10-known-issues).

### 7.9 Step 6: forensic evidence

`POST /api/v1/evidence/{incidentId}/bundles` seals the incident into a bundle.

**What is sealed:**

| Payload field | Content |
|---|---|
| `schemaVersion` | `0.3-ed25519-demo` |
| `incidentId`, `tenantId`, `transactionId` | From the incident |
| `evidence.linkedEvents` | Copy of every linked event |
| `evidence.claimDecision` | Copy of the claim decision |
| `explanation` | Copy of the threat assessment |
| `provenance` | Merkle leaves and root (below) |
| `previousBundleHash` | SHA-256 of this tenant's previous complete bundle, or null for the first |
| `issuedAt` | UTC time of issue |
| `signingMode` | `ED25519-SOFTWARE-DEMO` |

**Merkle tree.** Leaves are, in order: one per linked event, then the risk assessment,
then the claim decision. Each leaf hash is SHA-256 of the item's canonical JSON. Pairs
are hashed as `SHA-256(0x01 ‖ left ‖ right)`. On a level with an odd count, the last
node is paired with itself.

```mermaid
flowchart BT
    L1[event 1] --> N1[H 0x01 + e1 + e2]
    L2[event 2] --> N1
    L3[risk] --> N2[H 0x01 + risk + decision]
    L4[decision] --> N2
    N1 --> R[root]
    N2 --> R
```

**Signature and ID:**
- The canonical payload is signed with Ed25519.
- `bundleId` is `EVB-` followed by the first 16 hex characters (upper case) of the
  payload's SHA-256.
- Every bundle carries its own public key and its fingerprint (SHA-256 of the key).

**Chain per tenant.** Each new bundle points to the previous bundle **for the same
tenant**. The guided demo uses the tenant `client-demo-synthetic`, so its chain is
separate from the dashboard's `demo-payer` chain. Each call creates a new bundle,
because `issuedAt` changes.

```mermaid
flowchart LR
    B1[Bundle 1<br/>previousBundleHash = null] --> B2[Bundle 2<br/>previousBundleHash = SHA-256 of Bundle 1]
    B2 --> B3[Bundle 3<br/>previousBundleHash = SHA-256 of Bundle 2]
```

**Verification results** (`POST /api/v1/evidence/{bundleId}/verify`):

| Field | Meaning |
|---|---|
| `contentValid` | Signature, key fingerprint, bundle ID and Merkle provenance all check out ([5.12](#512-evidence-bundle-verification), checks 1–6) |
| `chainValid` | First bundle, or the predecessor exists, verifies, belongs to the same tenant and matches `previousBundleHash` |
| `valid` | `contentValid` and `chainValid` |
| `previousBundleId` | ID of the predecessor, when found |
| `mode` | `Ed25519-PUBLIC-KEY` |

**What tampering is caught:**

| Change made to a bundle | Caught by |
|---|---|
| Any payload field (score, event, decision, time) | Signature fails |
| Event content with the signature re-applied by someone else's key | Key or fingerprint does not match the pinned key |
| Provenance edited to match edited events | Signature fails |
| Predecessor bundle altered or removed | `chainValid` is false |
| Bundle ID changed | Bundle ID no longer matches the payload digest |

`POST /api/v1/demo/verify-tamper/{bundleId}` demonstrates this live by setting the
score to 0 on a copy: the original verifies and the copy does not.

**Keys.** Each engine process creates its own Ed25519 key at startup. After a restart
the key changes, and the in-memory bundles are gone. An exported bundle still verifies
offline against the fingerprint you recorded. The Python and Go engines have
different keys and separate chains.

**Offline verification:**

1. Fetch the trusted fingerprint from `GET /api/v1/evidence/public-key` and keep it
   somewhere independent of the bundle.
2. Save the bundle JSON (and its predecessor, if any).
3. Run:

   ```
   python tools/verify_evidence.py bundle.json --public-key-fingerprint <hex> --previous-bundle prev.json
   ```

The tool returns `VALID` (0), `INVALID` (1) or `PARTIAL` (2, when the chain was not
checked because no predecessor was supplied).

### 7.10 Worked example

These are real responses from the engine, using `samples/synthetic_cloud_event.json`
and a second event.

**1. Ingest two events**

```json
POST /api/v1/telemetry/events
{"tenantId":"demo-payer","eventType":"API_ACCESS","timestamp":"2026-10-10T12:00:00Z",
 "principalId":"synthetic-service-account","resourceId":"claims-api",
 "attributes":{"claimId":"CLAIM0001","apiCallCount":150,"unusualRegion":true,"failedLogins":6}}

200 → {"tenantId":"demo-payer","eventType":"API_ACCESS","timestamp":"2026-10-10T12:00:00+00:00",
       "principalId":"synthetic-service-account","resourceId":"claims-api",
       "attributes":{"claimId":"CLAIM0001","apiCallCount":150,"unusualRegion":true,"failedLogins":6},
       "eventId":"9d15513c8048e5e6e960af5c"}
```

```json
POST /api/v1/telemetry/events
{"tenantId":"demo-payer","eventType":"API_ACCESS","timestamp":"2026-10-10T08:15:30.25-04:00",
 "principalId":"synthetic-service-account","resourceId":"claims-api",
 "attributes":{"claimId":"CLAIM0001","permissionChange":true,"sourceIp":"10.0.0.1"}}

200 → {..., "timestamp":"2026-10-10T12:15:30.250000+00:00",
       "attributes":{"claimId":"CLAIM0001","permissionChange":true},
       "eventId":"2a0a8591571585fc2f649b47"}
```

The timestamp is now UTC, and `sourceIp` has been dropped.

**2. Correlate**

```json
POST /api/v1/incidents/correlate
{"tenantId":"demo-payer","transactionId":"CLAIM0001","decision":{"action":"QUARANTINE"}}

200 → {"incidentId":"INC-794BAD090A59","tenantId":"demo-payer","transactionId":"CLAIM0001",
       "linkedEvents":[ <event 9d15…>, <event 2a0a…> ],
       "cloudThreat":{"score":0.99,"label":"HIGH",
         "featureContributions":{"unusual_region":0.3,"high_api_velocity":0.35,
                                 "failed_logins":0.2,"permission_change":0.25},
         "modelId":"transparent-rule-demo-v0.2",
         "explanation":"Risk indicators: unusual_region, high_api_velocity, failed_logins, permission_change. This is a rule-based demonstration, not SHAP/LIME."},
       "claimDecision":{"action":"QUARANTINE"},
       "correlationBasis":"explicit tenant and claim identifier match; not causal proof"}
```

The first event fires three signals and the second fires `permission_change`. The sum,
0.05 + 1.10 = 1.15, is capped at 0.99.

The same request with `"tenantId":"other-tenant"` returns an incident with
`linkedEvents: []` and score 0.05 (LOW).

**3. What-if**

```json
POST /api/v1/counterfactuals/INC-794BAD090A59/simulate
{"removeSignal":"high_api_velocity","authorized":true}

200 → {"removedSignal":"high_api_velocity","before":0.99,"after":0.64,
       "feasibility":"caller-attested only; no permission-graph solver","simulationOnly":true}
```

**4. Seal and verify**

```json
POST /api/v1/evidence/INC-794BAD090A59/bundles
200 → {"bundleId":"EVB-A67742A64F318419",
       "payload":{"schemaVersion":"0.3-ed25519-demo","incidentId":"INC-794BAD090A59", ...,
                  "provenance":{"leaves":[{"type":"event","ref":"9d15513c8048e5e6e960af5c","hash":"9c78…11ce"},
                                          {"type":"event","ref":"2a0a8591571585fc2f649b47","hash":"2016…cf35"},
                                          {"type":"risk","ref":"risk","hash":"c1e8…1794"},
                                          {"type":"decision","ref":"decision","hash":"ef5b…715d"}],
                                "root":"a7e11e548136035c05ce14520f37c8d4f30d9b02046c2a91880b5395a4dabb2c"},
                  "previousBundleHash":"d852b449…d11129","issuedAt":"2026-12-01T00:32:50.942106+00:00",
                  "signingMode":"ED25519-SOFTWARE-DEMO"},
       "signature":"B3ivnR6o…EiHEAg==","publicKey":"xHI66XLX…SbdoM=",
       "publicKeyFingerprint":"390231fc…e40b1711","verificationAlgorithm":"Ed25519"}

POST /api/v1/evidence/EVB-A67742A64F318419/verify
200 → {"valid":true,"contentValid":true,"chainValid":true,
       "previousBundleId":"EVB-25ECCE91C2E8F2DF","mode":"Ed25519-PUBLIC-KEY",
       "publicKeyFingerprint":"390231fc…e40b1711"}
```

Hashes, signatures and keys are shortened with `…`. Signatures, keys, `issuedAt` and
bundle IDs differ on every run; event IDs, the incident ID, scores and the Merkle
root do not.

### 7.11 Dashboard behavior

| Where | What happens |
|---|---|
| **Claims Intelligence → Evaluate claim** | After validation, if the claim has an ID, the dashboard posts a **fixed synthetic event** (tenant `demo-payer`, 150 API calls, unusual region, 6 failed logins) carrying that claim ID. It then correlates with the claim's decision (the workflow decision, or the evaluator decision if the workflow has none). Every claim evaluated this way therefore scores 0.90 HIGH. Then **View linked investigation →** appears |
| **Threat Investigation** (left) | Incident ID, correlation basis, cloud risk as /100, number of linked events, and each event (type, time, principal → resource) |
| **Threat Investigation** (right) | Explanation text, one bar per contribution, **Simulate removal of API velocity signal** (what-if with `high_api_velocity`, authorized) and **Generate demo evidence bundle →** |
| **Forensic Evidence** | Bundle ID, Merkle root, algorithm, key fingerprint, verification result, **Verify again**, and the full bundle JSON |
| **Guided Client Demo** | Runs the whole chain in one call (`/demo/run/{scenario}`) under tenant `client-demo-synthetic`, then offers **Run tamper-detection proof** |

### 7.12 Investigation API reference

| Method and route | Body / query | Success | Errors |
|---|---|---|---|
| `POST /api/v1/telemetry/events` | event (7.2) | 200 normalized event | 422 missing fields, bad or naive timestamp, wrong types |
| `GET /api/v1/telemetry/events` | `?tenantId=` | 200 list | 422 without `tenantId` |
| `POST /api/v1/incidents/correlate` | `{tenantId, transactionId?, decision?}` | 200 incident | 422 wrong types |
| `GET /api/v1/incidents/{id}` | — | 200 incident | 404 `Incident not found` |
| `GET /api/v1/incidents/{id}/timeline` | — | 200 events, oldest first | 404 |
| `GET /api/v1/explanations/{id}` | — | 200 threat assessment | 404 |
| `POST /api/v1/counterfactuals/{id}/simulate` | `{removeSignal, authorized}` | 200 what-if result | 422 unsupported or unauthorized; 404 |
| `POST /api/v1/evidence/{incidentId}/bundles` | — | 200 bundle | 404 `Incident not found` |
| `GET /api/v1/evidence/{bundleId}` | — | 200 bundle | 404 `Bundle not found` |
| `POST /api/v1/evidence/{bundleId}/verify` | — | 200 verification result | 404 |
| `GET /api/v1/evidence/public-key` | — | 200 `{algorithm, publicKey, publicKeyFingerprint}` | — |
| `POST /api/v1/demo/verify-tamper/{bundleId}` | — | 200 `{originalValid, tamperedValid, explanation}` | 404 |

### 7.13 Storage design

Today every event, incident and bundle lives in process memory and disappears on
restart. Each engine has its own store. The planned Azure SQL design
([infra/migrations/002_investigation.sql](../infra/migrations/002_investigation.sql))
maps the same model to tables; it holds metadata only and must never store PHI.

| Runtime object | Planned table | Key columns |
|---|---|---|
| Telemetry event | `CloudEvents` | `EventId`, `TenantId`, `EventTime`, `PrincipalId`, `ResourceId`, `AttributesJson` (index on tenant and time) |
| Incident | `SecurityIncidents` | `IncidentId`, `TenantId`, `TransactionId`, `RiskScore`, `ModelId` |
| Incident ↔ event link | `IncidentEventLinks` | `IncidentId`, `EventId`, `CorrelationBasis` |
| Feature contributions | `FeatureAttributions` | `IncidentId`, `FeatureName`, `Contribution`, `Method` |
| What-if runs | `CounterfactualScenarios` | `IncidentId`, `ChangeJson`, `FeasibilityStatus` |
| Evidence bundle | `EvidenceBundles` | `BundleId`, `IncidentId`, `ProvenanceRoot`, `StorageUri`, `SignatureMode` |
| Chain of custody | `CustodyEvents` | `BundleId`, `Action`, `ActorId`, `EventTime` |

Production also needs tenant row-level security, retention rules, immutable (WORM)
storage for bundles and a managed signing key.

### 7.14 Investigation limitations

| Limitation | Consequence |
|---|---|
| Rule-based scoring with fixed weights | Not a trained or calibrated model; no SHAP/LIME |
| Correlation by identifier only | Activity without the claim ID is never linked; a link does not prove cause |
| Fixed event in Claims Intelligence | Dashboard claim investigations always show the same signals and 0.90 score |
| What-if subtracts from the capped score | Previews are low when the score is at the 0.99 cap ([7.8](#78-step-5-what-if-simulation)) |
| Feasibility is caller-attested | No permission graph or policy check stands behind `authorized: true` |
| Software key per process | Not hardware-backed; there are no trusted timestamps; the key changes on restart |
| In-memory state | Everything is lost on restart; nothing is retained or immutable |
| No authentication | Anyone who can reach the API can read or write any tenant's data |
| QUARANTINE is a label | No traffic is blocked or rerouted |

## 8. Keeping the Python and Go engines identical

Both engines must return the same results for the same request. The Go engine
copies the Python behaviors that affect results:
- whitespace trimming,
- decimal and float parsing,
- date parsing,
- character positions,
- `json.dumps` formatting for hashing and signatures,
- universal newlines when reading samples.

| How it is checked | Command |
|---|---|
| Python unit tests | `cd python-risk && pytest -q` |
| Go unit tests (ports of the Python tests) | `cd go-risk && go test ./...` |
| Cross-engine parity (samples, random mutations, demo, signature checks) | `python tools/compare_engines.py --python http://127.0.0.1:8000 --go http://127.0.0.1:8001` |

**Rule for changes:** change a rule in both engines, add or adjust tests in both, and
run the parity checker before release.

## 9. Security posture and limitations

| Area | Current state | Production direction |
|---|---|---|
| Authentication | None; all endpoints are open | API Management with OAuth2/mTLS |
| Tenant isolation | Filter on `tenantId` only | Row-level security, per-tenant keys |
| State | In memory; lost on restart | Azure SQL (`docs/schema.sql`), WORM blob storage |
| Signing | Ed25519 software key per process | Managed HSM, trusted timestamps |
| Scoring | Transparent rules | Trained, calibrated models with explainability |
| Quarantine | Recommendation label | Actual isolated routing |
| Standards | Selected public rules | Licensed TR3, certified SNIP, official code sets |
| Data | Synthetic only | PHI handling under HIPAA safeguards |

## 10. Known issues

| Issue | Effect | Status |
|---|---|---|
| `python-risk/cms_837i_cgs.py` line 37 looks up the segment index with `field[:3]`, which gives `'GS0'` for `GS08` | Python returns HTTP 500 when GS08 is wrong under the `cms-837i-cgs` profile. For example, an 837P file checked as 837I with that profile crashes it. The Go engine reports `CMS837I.GS08` correctly | Open. A one-line fix: map key `'GS0'` (or use `field[:2]` for GS) |
| Telemetry counts sent as strings (for example `"apiCallCount": "150"`) | Python raises an error comparing text with a number and returns HTTP 500 when correlating. Go skips the signal and returns 200 | Open. Send counts as JSON numbers; the fix is to reject non-numeric counts at ingestion in both engines |
| What-if uses the capped score | Removing a signal from a score at the 0.99 cap understates the result (for example 0.64 instead of 0.80) | By design today. A fix would re-score the remaining signals instead of subtracting |
| Dental (837D) | Samples can be listed, but the workflow rejects `claimType=837D` | Not implemented |
| Python tests on Windows | One test reads `main.jsx` without an explicit encoding and fails on cp1252 | Run with `PYTHONUTF8=1` or pass `encoding='utf-8'` |
