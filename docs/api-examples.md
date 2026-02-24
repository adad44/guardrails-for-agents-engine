# API Examples

## Create policy
```bash
curl -X POST http://127.0.0.1:8000/policies \
  -H 'content-type: application/json' \
  -d '{
    "policy_id":"FIN-001",
    "name":"High transaction requires approval",
    "priority":200,
    "policy_format":"structured",
    "definition":{
      "action_types":["transaction.execute"],
      "effect":"REQUIRE_APPROVAL",
      "conditions":[{"field":"payload.amount","operator":"gt","value":5000}],
      "reason":"Approval required over threshold",
      "requires_approval":true
    }
  }'
```

## Evaluate action
```bash
curl -X POST http://127.0.0.1:8000/evaluate \
  -H 'content-type: application/json' \
  -d '{
    "action_id":"act-100",
    "action_type":"transaction.execute",
    "payload":{"amount":7000},
    "context":{"workspace":"prod"}
  }'
```

## Review audit
```bash
curl 'http://127.0.0.1:8000/audit?limit=50'
```
