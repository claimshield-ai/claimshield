# ClaimShield AI v0.2.1: Decision Intelligence and scoped findings

- The workflow endpoint now returns `validation`, `decision`, and a unified `findings` array.
- Failed rules from the public preflight, demo SNIP rules, claim checks, and line checks are normalized with `level`, `claimIndex`, `lineIndex`, and `segmentIndex` when known.
- The dashboard shows failed rules grouped by interchange, claim, and line. Decision Intelligence now uses the workflow result when available, rather than displaying the older transaction scorer's unrelated ACCEPT decision.
- Select `demo-professional` in Claims Intelligence to execute illustrative SNIP-like 6/7 payer and partner rules.
- `INVALID` means this demo's executed rules failed, not a formal HIPAA rejection determination. `VALID_WITH_LIMITATIONS` means only the executed checks passed.
- The separate `Evaluate claim` action remains a basic heuristic scorer and should not be interpreted as the full workflow.

## Rebuild
`docker compose build --no-cache api dashboard`
`docker compose up -d --force-recreate`

Load `professional_837_demo_fail.edi`, select `837P`, choose `demo-professional`, then run the Edifecs-inspired workflow.
