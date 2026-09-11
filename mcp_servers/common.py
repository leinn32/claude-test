from __future__ import annotations

import json
from typing import Any

from schemas.alert import canonical_json


class TenantMismatch(PermissionError):
    pass


def mcp_text(payload: Any) -> dict[str, Any]:
    """MCP tool result shape verified on code.claude.com/docs/en/agent-sdk/custom-tools (0.2.152)."""
    return {"content": [{"type": "text", "text": canonical_json(payload)}]}


def mcp_error(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps({"error": message})}], "is_error": True}


def require_tenant(args: dict[str, Any], bound_tenant: str) -> str:
    t = args.get("tenant_id")
    if not t:
        raise TenantMismatch("tenant_id is required")
    if t != bound_tenant:
        raise TenantMismatch(f"server bound to tenant '{bound_tenant}', got '{t}'")
    return str(t)
