from __future__ import annotations

import logging

import httpx

from app.core.config import settings
from app.schemas import ActionRequest, DecisionResponse

logger = logging.getLogger(__name__)


def notify_decision(action: ActionRequest, decision: DecisionResponse) -> None:
    if not settings.webhook_url:
        return
    if decision.decision.value not in settings.webhook_events:
        return

    payload = {
        "action_id": action.action_id,
        "action_type": action.action_type,
        "decision": decision.model_dump(mode="json"),
    }
    try:
        httpx.post(settings.webhook_url, json=payload, timeout=3.0)
    except Exception:  # noqa: BLE001
        logger.exception("Failed to deliver webhook notification")
