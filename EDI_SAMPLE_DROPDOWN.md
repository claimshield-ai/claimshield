# Claims Intelligence — EDI file dropdown

The dashboard lists every flat `.edi` file in `samples/` through `GET /api/v1/samples/837` and loads the selected file via `GET /api/v1/samples/837/file/{filename}`. The selected file is loaded into the editable EDI payload textarea and used by all existing evaluation and workflow buttons. The claim type is inferred from the 837 implementation version where possible; users can override it using the claim type selector. Unsupported 837D workflows remain disabled.

## Docker Desktop (Windows)

From the extracted `claimshield-ai` directory:

```powershell
docker compose down
docker compose build --no-cache
docker compose up -d --force-recreate
```

The Compose configuration bind-mounts `./samples:/samples:ro`. To add or modify an EDI file, save it under the project `samples/` folder, click **Refresh file list**, select the file, then click **Reload selected sample** after subsequent edits. No rebuild is needed for sample edits. Rebuild the API image for Python code changes and dashboard image for React changes.

The API only serves `.edi` files directly in the samples folder; it does not serve arbitrary filesystem paths. Synthetic data only; do not use PHI in this public demo.
