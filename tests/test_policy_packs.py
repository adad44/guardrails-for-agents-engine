from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from app.engine import evaluate_action
from app.schemas import ActionRequest


def _policy(item: dict):
    return SimpleNamespace(
        policy_id=item["policy_id"],
        name=item["name"],
        priority=item["priority"],
        definition=item["definition"],
        enabled=True,
    )


def test_critical_ops_pack_behaviors() -> None:
    policy_pack = Path("examples/policy-packs/critical-ops.json")
    items = json.loads(policy_pack.read_text())
    policies = [_policy(x) for x in items]

    force_push = evaluate_action(
        ActionRequest(action_type="git.push", payload={"force": True, "branch": "main"}),
        policies,
    )
    assert force_push.decision.value == "DENY"
    assert force_push.policy_id == "OPS-GIT-CRIT-001"

    inbox_delete = evaluate_action(
        ActionRequest(action_type="email.delete", payload={"folder": "inbox", "message_id": "1"}),
        policies,
    )
    assert inbox_delete.decision.value == "REQUIRE_APPROVAL"
    assert inbox_delete.policy_id == "COM-EMAIL-CRIT-001"
