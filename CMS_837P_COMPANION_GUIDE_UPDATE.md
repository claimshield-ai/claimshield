# ClaimShield AI v0.2.1 — CMS/CGS 837P Professional validation

**Basis:** User-supplied *CMS Standard Companion Guide Health Care Claim Professional (837P)*, version 10.0 (August 2026), based on ASC X12N 005010X222A1.

## Scope and unchanged behavior

The existing header tabs, Claims Intelligence EDI payload dropdown and editor, editable Prior Claim IDs, single **Evaluate claim** button, right-hand Decision Intelligence, all 837I validation, other tabs, and API routes are preserved. The Evaluate claim button now chooses `payerProfile: cms-837p-cgs` for 837P; 837I still uses `cms-837i-cgs`. Clients can continue to call the API with other profiles, including `demo-professional`, explicitly.

## Implemented selected 837P companion-guide edits

| CMS guide location | Demo implementation |
|---|---|
| pp. 11–12, Tables 3–4 | ISA01/02/03/05/07/14, GS02/03/04/08, allowed MAC receiver IDs, sender/receiver envelope consistency |
| pp. 14–16, Tables 6 and General Transaction Notes | Selected rejected segments (CUR, 2010AA REF, 2010BA REF*SY, 2010BB REF, 2300/2400 CN1, 2400 HCP), rejection of 2000C patient HL, single GS per interchange |
| pp. 17–19, Tables 7–10 | ST02 uniqueness, BHT02=00, BHT06=CH, submitter/receiver IDs matching ISA/GS |
| pp. 20–22, Tables 13–18 | Subscriber HL04=0, SBR01=P/S, SBR02=18, SBR09=MB, 2010BA NM102/NM108/MBI format, birth date, payer qualifier PI |
| p. 23, Table 19 | Original claim frequency CLM05-3=1, charge limit/precision, CLM01 warning, primary claim total = sum of SV102 |
| p. 24, Table 21 | When service SV105 POS is 21, 51 or 61, claim DTP*435 is required |
| pp. 24–25, Tables 22–23 | PWK attachment type; selected date checks |
| pp. 27–28, Other Subscriber | Selected secondary payer SBR/AMT edits and primary claim 2320 CAS restriction |
| pp. 29–30, Table 35 | SV101 HC qualifier, SV102 charge range/precision, SV103 MJ for anesthesia modifier, UN otherwise, SV104 units |
| p. 36, Tables 44–46 | NDC LIN02=N4 and 11 numeric LIN03, CTP04 units, SV1 modifier J1 -> REF*XZ |

Every detected failure provides rule ID, message, scope, segment index and (where applicable) claim and service-line index, which flow into the unchanged Decision Intelligence panel.

**Not implemented:** complete TR3 / all WEDI SNIP checks, code-set membership and effective dates, full COordination of Benefits arithmetic, NPI external enrollment/PECOS, 277CA/999/TA1 production acknowledgments, specialized DME CMN/FRM rules, all diagnosis and procedure coding edits and actual CMS acceptance. Source guide expressly supplements rather than replaces the licensed X12 TR3. Passing means only selected publicly described checks passed; never interpret as HIPAA certification.

## Included EDI test files

- `samples/professional_837_cms_cgs_pass.edi` — passes selected public 837P checks (synthetic data).
- `samples/professional_837_cms_cgs_fail.edi` — intentionally fails ISA03, Medicare subscriber rules, claim charge balancing, SV101, SV103 and SV104.

Both are loaded through the existing dynamic dropdown. Other sample files are preserved and may fail when evaluated against **CMS** rather than a generic demo payer; that is expected.

## API

`POST /api/v1/workflow/837/process`

```json
{
  "edi": "<complete 837P content>",
  "claimType": "837P",
  "payerProfile": "cms-837p-cgs",
  "priorClaimIds": [],
  "simulateHandoff": false
}
```

See `cms837pCompanionChecks`, `findings`, `validation`, and `decision` in the response. `cms837iCompanionChecks` is unchanged for Institutional claims. The profile is applied automatically by Claims Intelligence for 837P.

## Local tests and startup

```powershell
cd python-risk
python -m pytest -q
cd ..
docker compose down
docker compose build --no-cache api dashboard
docker compose up -d --force-recreate
```

Open http://localhost:5173 and choose a CMS 837P sample. The current validation does not require live connection to CMS, but that also means it cannot establish real trading partner authorization or adjudication eligibility.
