# ClaimShield AI — Edifecs-inspired 837 intake PoC

Based on the supplied `Edifecs_Validation.docx` workflow description; this is an independent prototype, not Edifecs code or an Edifecs integration.

## Scope
- Supported: 837P and 837I only. Dental 837D remains unsupported by the compliance preflight.
- Intake: parses one uploaded X12 interchange into CLM-level records and LX/SV1/SV2 service lines; no production multi-interchange transaction router.
- Syntax preflight: existing public X12 envelope and basic 837 checks; **not** complete SNIP 1–7 or licensed X12 TR3 validation.
- Claim/line: charge amounts, line types, LX identifiers, sum of service-line charges versus CLM02, optional claim maximum, duplicate claim IDs provided by caller.
- Business rules: only the documented configurable demo maximum and duplicate ID warning. No payer eligibility or actual benefit adjudication.
- Transformation: internal JSON preview for claims that pass implemented checks; not payer-specific mapping.
- Handoff: **simulation flag only**, no downstream calls.
- Acknowledgements: explicit `NOT_GENERATED` for TA1/999/277CA. Production generation requires standards-conformant EDI implementation.
- SNIP stage event labels are *partial/not evaluated*, not certifications.

## Run

```powershell
docker compose down
docker compose build --no-cache
docker compose up -d --force-recreate
docker compose ps
```

Dashboard: http://localhost:5173 — Claims Intelligence → choose 837P or 837I → **Run Edifecs-inspired validation workflow**.

Endpoint: `POST http://localhost:8000/api/v1/workflow/837/process`

```json
{
  "edi": "ISA*...~",
  "claimType": "837I",
  "serviceDate": "2026-10-14",
  "payerProfile": "generic",
  "maxCharge": 50000,
  "priorClaimIds": [],
  "simulateHandoff": true
}
```

Samples are read by the existing `/api/v1/samples/837/{claim_type}` endpoint from the bind-mounted `./samples` directory. Save changes to samples and click Reload; no rebuild needed. For changes to Python or React code, rebuild images.

## Next production work
Licensed X12 TR3 validation, effective-date ICD/CPT/HCPCS/CDT/taxonomy and NPI lookups, payer companion-guide rules, 999/TA1/277CA generators, durable claim-level status tracking, secure PHI processing, replay/idempotency, historical duplicate index, real payer-specific transformation, and authenticated adjudication adapters.
