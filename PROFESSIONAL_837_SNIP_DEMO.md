# ClaimShield 837 Professional SNIP-like demo

This update provides a complete synthetic professional 837P file, plus a deliberately invalid copy. It is not HIPAA certification or a licensed X12 implementation-guide validator.

## Sample files
- `samples/professional_837.edi`: two service lines, balanced total, diagnosis and pointers, service dates, aligned interchange and functional-group IDs.
- `samples/professional_837_demo_fail.edi`: deliberate invalid diagnosis pointer, place of service, and sender mismatch.

## Running
Choose `837P`, load the sample, and call `POST /api/v1/workflow/837/process` with `payerProfile: "demo-professional"`. The demo profile enables:
- Category 6: illustrative payer policy (place of service 11, claim charge <= 500).
- Category 7: illustrative trading partner sender/receiver match (GS02/ISA06, GS03/ISA08).

The existing demo also performs selected category 1–5 checks, including envelope/control count, claim-line totals, diagnosis-pointer relationships, date presence, and code *format* checks. It does NOT verify code-set membership, complete situational rules, plan benefits, or real trading-partner companion guides.

For a failing example, load `professional_837_demo_fail.edi`. For live sample updates, use the existing API sample endpoint or read the file from the mounted `samples` directory.

## Docker
`docker compose build --no-cache && docker compose up -d --force-recreate`
