# Operations Runbook

## Deploy
1. Configure env vars (`GUARDRAILS_DATABASE_URL`, optional auth/webhooks).
2. Start service: `uvicorn app.main:app --host 0.0.0.0 --port 8000`.
3. Verify health: `GET /health`.

## Baseline checks
- `GET /policies` returns expected active policies.
- `POST /evaluate` for known deny/approval scenarios.
- `GET /audit?limit=20` has fresh entries.

## Incident handling
- Unexpected ALLOW: inspect `/audit` decision payload + matched policy chain.
- Excessive DENY: check recently changed policies (`priority`, `enabled`, `definition.conditions`).
- Webhook delivery issues: verify receiver URL and network egress.

## Rollback approach (manual)
- Disable problematic policy using `PATCH /policies/{id}` with `enabled=false`.
- Re-enable prior stable policy if available.
- Replay recent actions (if endpoint enabled in branch) to validate expected behavior before full re-enable.

## Maintenance
- Run tests before deploy: `PYTHONPATH=. pytest -q`.
- Seed only in controlled environments.
- Review audit volume and retention regularly.
