# Dynamic 837 sample loading and reliable Docker rebuilds

## Source of truth
- `samples/professional_837.edi` (837P; original synthetic PoC baseline)
- `samples/institutional_837.edi` (837I; synthetic example)
- `samples/dental_837.edi` (837D; **not included**: provide your validated synthetic dental sample)
- API reads files from `/samples` at request time via `/api/v1/samples/837/{claim_type}`.
- React fetches selected sample via API and uses the **same `edi` state** for textarea and claim/compliance submissions. Click **Reload sample from folder** to discard edits and re-read the file.
- The guided demo reads `professional_837.edi` at request time.

## Docker mapping
- API build context: project root, Dockerfile.api; copies `python-risk/` and `samples/`.
- Compose bind mount: `./samples:/samples:ro` (file changes visible without rebuilding).
- Dashboard build context: `./frontend`; includes `src/main.jsx` and `vite.config.js`.
- Vite proxies `/api` to `http://api:8000`; browsers use relative URLs, including Cloudflare.

## Rebuild after code changes (PowerShell, from directory containing compose)
```
docker compose config
docker compose build --no-cache
docker compose up -d --force-recreate
docker compose ps
docker compose logs --tail=50 api dashboard
```
Sample `.edi` edits alone do **not** require rebuild; click **Reload sample from folder**. Python or React source changes **do** require rebuild with this Compose file.

## Verify
```
curl.exe http://localhost:8000/api/v1/samples/837
curl.exe http://localhost:8000/api/v1/samples/837/837I
curl.exe http://localhost:5173/api/v1/samples/837/837I
```
Check browser DevTools > Network > `/api/v1/samples/837/837I` and the validation POST request body.

## Limitations
Existing compliance module only supports 837P and 837I; dental is listed as sample-only until its rule engine is implemented. Samples are synthetic demonstration fixtures and not certified TR3 compliant. The public tunnel requires access controls before handling any sensitive information.
