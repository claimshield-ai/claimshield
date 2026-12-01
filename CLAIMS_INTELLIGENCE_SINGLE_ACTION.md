# Claims Intelligence single-action update

- The Claims Intelligence page has one **Evaluate claim** button.
- Enter or paste 837P/837I EDI into the payload textbox. A Professional sample is preloaded when available.
- Type historical claim IDs into **Prior Claim IDs**, separated by commas, semicolons, or newlines. These values are sent with every evaluation; no fixed prior claim ID is supplied.
- The Evaluate claim button calls `/api/v1/workflow/837/process`, which runs the existing preflight, demo relational/situational checks, payer demo rules, claim balancing, and service-line validation.
- Right-side Decision Intelligence displays status, failure reasons, claim/line/segment context, and warnings.
- Claim IDs matching user-entered historical IDs fail the demo duplicate check. This is an exact ID comparison, not a clinical duplicate determination.
- Removed unrelated tabs, buttons, dropdowns, investigation and evidence content, and the long synthetic-data footer from the UI.
- Coverage limitation: the API is **not** a complete CMS/HIPAA/TR3 validator; no licensed TR3, production code-set service, payer companion guides, or production 999/277CA generation is included.

## Run

```powershell
docker compose down
docker compose build --no-cache api dashboard
docker compose up -d --force-recreate
```

Open http://localhost:5173. Paste `samples/professional_837_demo_fail.edi` into the payload box to see failure details.
