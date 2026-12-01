# ClaimShield AI v0.2.1 — CMS/CGS Institutional Companion Guide update

Source: attached **CMS Standard Companion Guide, Health Care Claim Institutional (837I), version 10.0, August 2026**, for ASC X12 005010X223A2. The guide supplements, and does not replace, the licensed TR3.

## Preserved UI and endpoints
- Original header navigation tabs retained.
- Claims Intelligence still has an EDI file dropdown, editable payload, Prior Claim IDs input, **one Evaluate claim** button, and right-side Decision Intelligence results.
- Existing API and Professional claim workflow remain in place.
- The dashboard now automatically selects `payerProfile="cms-837i-cgs"` for **837I**, while keeping `demo-professional` for 837P.
- Programmatic clients can opt out by using `payerProfile="generic"` for 837I.

## Added checks (conditional on 837I + cms-837i-cgs profile)
- Section 6, Tables 3–4: ISA01, ISA02, ISA03, ISA04 informational, ISA05/ISA07 qualifiers, ISA14, inbound MAC receiver ID, ISA/GS identifier alignment, GS04 nonfuture, GS08 005010X223A2.
- Section 7, Table 5: unsupported patient HL (2000C), CUR, 2010BA REF*SY, 2010BB payer REF, and 2300 CN1.
- Section 10, Tables 6–12: ST02 positive/unique, BHT02 00, BHT06 CH, 1000A/1000B submitter and receiver cross-field matches, 2010AA ZIP+4 recommendation represented as rule, 2000B HL/SBR, 2010BA subscriber MBI format, payer qualifier, future birth date.
- Section 10, Tables 13, 20, 23–24: claim ID 20-char storage warning, primary payer claim balancing, certain COB 2320 relationships, service line LX01 1–449, SV202 HC/HP, SV203 positive with ≤2 decimals, SV205 positive ≤999999.9 with ≤1 decimal, LIN03 11-digit NDC and CTP04 bounds.
- Page 25 service-date future checks on specific DTP*472 values, with exceptions requiring further configuration.
- All findings retain rule ID, scope (interchange/claim/line), original segment index, and authority for the right-side Decision Intelligence panel.

## Sample payloads
- `samples/institutional_837_cms_cgs_pass.edi`: public-rule demonstration with a synthetic subscriber ID (NOT a real beneficiary).
- `samples/institutional_837_cms_cgs_fail.edi`: intentionally invalid SBR02 and service-line qualifiers/amount/units.
- Existing original samples untouched. Under the new CMS 837I profile, the older institutional sample is expected to fail because it has non-Medicare demo identifiers and values.

## Important limitations
This is a **selected implementation of publicly visible companion-guide edits**, not full TR3 validation, HIPAA certification, claim adjudication, MAC trading-partner authorization, code-set membership checking, or 999/277CA generation. Certain nuanced guide rules (e.g. transport-only attending physician, some 2320/2430 COB math, location-specific 2330 loops, full situational usage) are not implemented yet. Medicare-specific controls should not be imposed on commercial 837I submissions; use an appropriate profile. The guide does not define the complete TR3. No claims have been transmitted to CMS.

## Run
```powershell
docker compose down
docker compose build --no-cache api dashboard
docker compose up -d --force-recreate
```
Open http://localhost:5173; Claims Intelligence > select one of the new 837I samples > Evaluate claim.

## Tests
From `python-risk`, run `python -m pytest -q`.
