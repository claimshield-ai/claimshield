# ClaimShield AI — Client Presentation Guide (v0.2.1)

## Fastest startup (Docker)
From the repository root:
```bash
docker compose up --build
```
Open **http://localhost:5173**. Select **Guided Client Demo**. No external cloud account is required.

## Startup without Docker
Install Python 3.11+, Node.js 20+ and optionally .NET 10 SDK.

Terminal A:
```bash
cd python-risk
pip install -r requirements.txt
uvicorn api:app --host 127.0.0.1 --port 8000
```
Terminal B:
```bash
cd frontend
npm install
# Uses Vite proxy to local Python API; .NET gateway optional
API_PROXY_TARGET=http://localhost:8000 npm run dev
```
On Windows PowerShell use `$env:API_PROXY_TARGET="http://localhost:8000"; npm run dev`.

To demonstrate .NET 10 as the gateway instead, run `dotnet run --urls http://localhost:5050` in `backend/ClaimShield.Api`, then set the frontend proxy target to http://localhost:5050.

## 8-minute presentation script
1. **Minute 0–1:** Introduce the two domains: healthcare claim validation and cloud security threat investigation.
2. **Minute 1–3:** Select **Compromised API + duplicate claim**, click **Run live demonstration**. Highlight the backend-generated validation, claim decision, cloud risk, and linked event.
3. **Minute 3–4:** Open **Threat Investigation** and explain the rule contribution breakdown and exact-match correlation (not proof of causality).
4. **Minute 4–5:** Run the What-If preview and clarify it is a constrained demo, not a production policy solver.
5. **Minute 5–6:** Open **Forensic Evidence**. Show Merkle root, demo signature, and verify operation.
6. **Minute 6–7:** Return to Guided Demo and click **Run tamper-detection proof**. Show the original verifies and modified evidence fails.
7. **Minute 7–8:** Switch to **Legitimate claim** to contrast the cloud risk; close with the roadmap.

## Customer-facing boundaries
- **Synthetic data only**; never paste PHI into the demo.
- **No claim of production readiness or HIPAA certification**.
- **Claim risk and cloud risk are heuristics**; SHAP/LIME, trained AI, and explainability calibration are not implemented.
- **HMAC integrity is a demonstration substitute**, not hardware-rooted asymmetric signatures, secure timestamps, or WORM.
- **QUARANTINE is a recommendation only**; no enforcement/traffic routing exists yet.
- **In-memory state resets on restart**. No customer authentication, RBAC, tenant isolation enforcement, or durable DB persistence.
- **No cloud resources are provisioned**. Azure SQL schema and Azure-ready service boundaries are included for later deployment.

## Acceptance criteria
- All three demo scenarios return valid claim, incident, and evidence structures.
- Original evidence verifies; altered evidence does not.
- Legitimate scenario has lower cloud threat score than compromised-API scenario.
- The UI loads without requiring manual API calls.
- The evidence limitations are clearly labeled.
