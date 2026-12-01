# Claims Intelligence: dropdown and header tabs restored

This update starts from the single-action ClaimShield AI v0.2.1 ZIP and restores the original four header tabs: Guided Client Demo, Claims Intelligence, Threat Investigation and Forensic Evidence. Claims Intelligence is selected by default.

Claims Intelligence retains the single **Evaluate claim** action, the editable EDI payload, dynamic Prior Claim IDs input, and the right-side validation/Decision Intelligence results.

A dropdown discovers `.edi` files via `GET /api/v1/samples/837` and loads a selected file via `GET /api/v1/samples/837/file/{filename}`. Selecting a file resets the previous validation response. The API reads files from `samples/`; sample file loading depends on the existing volume mount and API availability.

No extra validation buttons or payer/transaction dropdowns were restored within Claims Intelligence; claim type is detected from ST03. Other top-level tabs retain their previous actions.

Run `docker compose down && docker compose build --no-cache api dashboard && docker compose up -d --force-recreate`. Open http://localhost:5173 and use Claims Intelligence.

Note: these are demo checks and do not constitute comprehensive HIPAA/CMS/TR3 certification.
