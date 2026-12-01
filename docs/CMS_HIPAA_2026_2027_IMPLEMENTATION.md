# CMS / HIPAA 837 preflight extension (Client Demo Edition)

## Scope and limitations

`POST /api/v1/compliance/837/evaluate` performs **partial, public-rule preflight** checks and returns no raw claim content. This is NOT an X12-certified validator, Medicare claims adjudicator, payer-specific edit engine, or HIPAA compliance attestation. Never upload real PHI to this demonstration deployment. The existing `/api/v1/transactions/evaluate` behavior is unchanged.

Implemented: ISA delimiter and minimum-length checks, required envelope segment presence, ST01 and ST03 837P/837I identifiers, GS01, SE01 segment count, ST/SE, GS/GE, ISA/IEA control matching, GE01/IEA01 counts, basic CLM ID/charge checks, service-line warning, ICD-10-CM format checks, FY2027 effective-period flag, SHA-256 input digest, non-certification status.

Not implemented: full 837 TR3 loops, repetitions, situational edits, balancing, qualifiers, HIPAA 999/277CA acknowledgements, 837D, Medicare edits, NCCI/MUE, LCD/NCD, coverage, member eligibility, NPI validation, taxonomy, payer companion guides, complete ICD-10-CM/PCS release ingestion, POA, code billability, code-to-date validity, CPT/HCPCS licenses, security program controls or HIPAA Privacy/Breach compliance. All such checks remain NOT_EVALUATED rather than implicitly passing.

## Regulatory baseline (as reviewed 2026-10-14)

- 837P `005010X222A1`; 837I `005010X223A2` per CMS Medicare FFS.
- FY2027 ICD-10-CM code-set period begins 2026-10-01. Inpatient ICD-10-PCS releases can have additional midyear periods.
- Medicare FFS companion guides supplement, never replace, X12 TR3s; implement by payer/MAC.
- HHS HIPAA Security Rule (45 CFR 164 Subpart C) applies to ePHI security. A 2025 cybersecurity amendment was proposed, not assumed effective here.
- CMS finalized a separate claims-attachments/electronic-signatures rule in 2026; attachments are not 837 payload validation and must be implemented separately with their own compliance dates.

## API example

```powershell
$body = @{ edi = (Get-Content .\samples\synthetic_837.edi -Raw); claimType = '837P'; serviceDate = '2026-10-14'; payerProfile = 'generic' } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri 'http://localhost:8000/api/v1/compliance/837/evaluate' -ContentType 'application/json' -Body $body
```

## Production implementation plan

1. License/obtain the applicable X12 TR3 implementation guides and build a profile-driven 837P/837I validator with rule traceability and 999/277CA outputs.
2. Load authoritative, dated FY2026/FY2027 ICD-10-CM and ICD-10-PCS code tables, POA exemption files, and applicable CPT/HCPCS references under proper licensing; validate service vs discharge dates.
3. Introduce payer/MAC companion guide rule packs, including Medicare FFS jurisdiction, NPI/taxonomy and payer identifiers, medical necessity and coverage edits as separate stages.
4. Enforce HIPAA program safeguards: threat/risk analysis, BAA, least privilege, access audit, encryption at rest/in transit, key management, retention/deletion, incident response, backup/recovery and vulnerability management; prevent PHI from entering logs or public demo endpoints.
5. Version each rule with source, effective/retirement dates, payer, claim type, severity, exceptions, approval history and regression test corpus.
6. Validate through trading-partner certification, independent compliance/legal review, security assessment, and Medicare test transactions before production use.

## Sources

- CMS FFS versions: https://www.cms.gov/medicare/regulations-guidance/legislation/versions-5010-d0-30/ffs-updates
- CMS companion guides: https://www.cms.gov/medicare/coding-billing/electronic-billing/medicare-fee-for-service-compainion-guides
- CMS ICD-10: https://www.cms.gov/medicare/coding-billing/icd-10-codes
- HHS Security Rule: https://www.hhs.gov/hipaa/for-professionals/security/index.html
- CMS claims attachments rule: https://www.cms.gov/newsroom/fact-sheets/administrative-simplification-adoption-standards-health-care-claims-attachments-transactions
