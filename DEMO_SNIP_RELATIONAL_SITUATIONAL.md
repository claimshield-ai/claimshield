# ClaimShield AI v0.2.1 — selected SNIP-like demo rules

This is an **independent, original, limited demo rule set**. It is NOT Edifecs software, licensed X12 TR3 validation, certified WEDI SNIP 1–7 compliance, code-set membership verification, HIPAA certification, or production payer edits.

## What runs

- Existing envelope preflight: ISA/GS/ST/SE/GE/IEA control references and counts, implementation identifier, basic claim charge.
- Existing workflow: CLM02 versus service-line charges, missing LX, expected SV1/SV2, duplicate claim ID warnings and configurable charge cap.
- New `demoSnipChecks`: selected 837I CL1 and DTP*434 requirements **as demo policy**; 837P diagnosis presence; service-type relationship; SV107 diagnosis pointers (when provided); per-line DTP*472 presence warning; ICD-10 format (not code validity); SV1 HC qualifier presence; SV2 four-digit revenue-code format.
- Findings include `snipCategory`, `level`, `claimIndex`, `lineIndex`, and `segmentIndex`. `coverage` lists exactly which categories are partially covered, demo-executed, format-only, or not evaluated.

## API

`POST /api/v1/workflow/837/process` with `{ "edi": "...", "claimType": "837I", "payerProfile": "generic" }`.

Read `demoSnipChecks.status`, `demoSnipChecks.findings`, and `demoSnipChecks.coverage`. These are displayed in the React workflow panel.

**Status meaning**: `DEMO_CHECKS_EXECUTED` means the configured subset ran, **not** that HIPAA SNIP 1–7 passed. The overall workflow can still be `PREFLIGHT_PASS_INCOMPLETE`.

## Scope and limitations

- SNIP category labels are an approximate reporting taxonomy, not a claim of full coverage. Category 6 plan/product and category 7 trading-partner rules remain `NOT_EVALUATED`.
- Demo 837I CL1 and DTP*434 checks are intentionally simplified; actual situational applicability depends on the implementation guide, claim context, and payer companion guide. Do not reject live claims using these checks without validation against those sources.
- Codes are **format-checked only**; authoritative ICD-10-CM, CPT/HCPCS, revenue, provider taxonomy, NPI registry, eligibility and benefit reference data are not loaded.
- No production 999, TA1, or 277CA acknowledgements are generated; no adjudication handoff occurs.
- The included Professional sample is minimal and intentionally does not meet the demo's diagnosis/service-line requirements; use it as a negative test or replace it with a complete synthetic 837P.
- Dental 837D is not implemented in this codebase.

## Docker Desktop rebuild

From the extracted `claimshield-ai` directory:

```powershell
docker compose down
docker compose build --no-cache
docker compose up -d --force-recreate
docker compose ps
```

EDI files in `samples/` are bind-mounted read-only and reload without rebuilding. Python and React code changes require rebuilding the corresponding image.

## Tests

```powershell
docker compose exec api python -m pytest -q
```

If pytest is not installed in the image, run the tests in a local Python environment with pytest installed, or add it as a dev/test dependency.
