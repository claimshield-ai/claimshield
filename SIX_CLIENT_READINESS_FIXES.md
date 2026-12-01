# ClaimShield AI v0.2.1 — six client-readiness fixes

## Fixed behaviors

1. **Compromised API + duplicate claim**: on each run the API reads the current 837P file, extracts `CLM01`, uses this actual value as `priorClaimIds` for the duplicate scenario, and verifies the resulting `DUPLICATE_CLAIM_ID` risk signal. Sample `PROFCLM001` gives **QUARANTINE**, score **0.75** when no other risk signals change. The scenarios without a duplicate supply an empty history.
2. **Claims edit crash**: both fields clear the active workflow/claim/incident/bundle states using existing state setters; `setResult` is removed.
3. **Secret-free verification**: evidence bundles are now signed with **Ed25519**, not HMAC. The complete bundle contains a public key; `GET /api/v1/evidence/public-key` publishes it. An investigator can verify exported JSON offline without server or signing secret. **Important**: independently pin the public key fingerprint: an attacker who can replace a bundle *and its embedded key* can forge an internally consistent bundle. Software demo keys are generated on API startup; there is no PKI identity, trusted timestamp, hardware-backed signing, or revocation.
4. **Hash chain**: each new bundle for a tenant stores SHA-256 of the entire preceding signed bundle in `previousBundleHash`. The API indexes predecessors and returns `contentValid`, `chainValid`, `previousBundleId`, `valid`. The linkage is calculated under a process lock. To verify chain continuity offline provide the predecessor bundle; this demonstrates linked records but is **not** append-only storage or WORM. State and keys are in memory and lost on restart.
5. **.NET gateway**: proxies the required `GET` sample discovery/file routes and `POST` workflow/compliance routes, plus the public key route, preserving backend HTTP status and JSON. The proxy routes are source-reviewed; the runtime cannot test .NET here.
6. **Claim-to-investigation linkage**: the Claims tab derives the transaction ID from the entered EDI, uses the typed prior IDs, creates a specifically **synthetic** telemetry event for that same claim ID, correlates it, then offers a navigation button for Threat Investigation. The incident decision comes from workflow validation, not an unrelated prior hardcoded decision. The Guided Demo likewise uses the evaluated transaction ID in telemetry.

## Test

```bash
python -m pytest python-risk/tests -q
```

## Offline verification

Download a JSON bundle via `GET /api/v1/evidence/{bundleId}` (or save the evidence manifest). Independently obtain and retain `publicKeyFingerprint` from `GET /api/v1/evidence/public-key`, preferably before distributing bundles.

```bash
python tools/verify_evidence.py evidence.json --public-key-fingerprint <trusted_sha256_hex>
python tools/verify_evidence.py second.json --public-key-fingerprint <trusted_sha256_hex> --previous-bundle first.json
```

`VALID` exits 0, `INVALID` exits 1, and `PARTIAL` (authentic current bundle but predecessor missing) exits 2. Only one predecessor hop is checked per command; verify each prior link to audit the entire chain.

## What remains intentionally unchanged

Institutional 837I and Professional 837P companion-guide checks, EDI sample dropdown, header tabs, prior claim field, single **Evaluate claim** validation button, right-side Decision Intelligence, and the existing separate Guided Demo and Forensic Evidence views.

**Client disclaimer**: rules are demo/public CMS preflight, not comprehensive HIPAA TR3 validation. Cloud events in Claims Intelligence are intentionally synthetic. This is not a production evidence-preservation service.
