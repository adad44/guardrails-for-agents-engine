from __future__ import annotations

from typing import Literal

from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader

from app.core.config import settings

Role = Literal["viewer", "editor", "admin"]

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
role_header = APIKeyHeader(name="X-Role", auto_error=False)


def require_api_key(api_key: str | None = Depends(api_key_header)) -> None:
    expected = settings.admin_api_key
    if not expected:
        return
    if api_key != expected:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")


def _require_role(allowed: set[Role]):
    def checker(role: str | None = Depends(role_header), _: None = Depends(require_api_key)) -> None:
        if not settings.admin_api_key:
            return
        effective_role = (role or "viewer").lower()
        if effective_role not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")

    return checker


require_policy_read = _require_role({"viewer", "editor", "admin"})
require_policy_write = _require_role({"editor", "admin"})
require_policy_admin = _require_role({"admin"})
