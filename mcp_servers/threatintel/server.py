from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_servers.common import mcp_error, mcp_text, require_tenant


class FixtureIntelBackend:
    """Serves ``eval/fixtures/enrichment/<tenant>.json``: {"hash": {...}, "ip": {...}, "cve": {...}}."""

    def __init__(self, root: str | Path, tenant_id: str):
        p = Path(root) / f"{tenant_id}.json"
        self.data: dict[str, dict[str, Any]] = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}

    def lookup(self, indicator_type: str, indicator: str) -> dict[str, Any]:
        hit = self.data.get(indicator_type, {}).get(indicator.lower())
        if hit is None:
            return {"provider": "fixture", "verdict": "unknown", "detail": {}}
        return hit


def make_tools(backend: FixtureIntelBackend, bound_tenant: str) -> dict[str, Any]:
    def _mk(indicator_type: str, arg: str):
        async def fn(args: dict[str, Any]) -> dict[str, Any]:
            try:
                require_tenant(args, bound_tenant)
            except PermissionError as e:
                return mcp_error(str(e))
            ind = str(args.get(arg, ""))
            res = backend.lookup(indicator_type, ind)
            return mcp_text({"indicator": ind, "indicator_type": indicator_type, **res})
        return fn

    return {"lookup_hash": _mk("hash", "sha256"), "lookup_ip": _mk("ip", "ip"), "lookup_cve": _mk("cve", "cve_id")}


TOOL_SCHEMAS = {
    "lookup_hash": ("Look up a file hash (VirusTotal/MISP)", {"tenant_id": str, "sha256": str}),
    "lookup_ip": ("Look up an IP (Shodan/MISP)", {"tenant_id": str, "ip": str}),
    "lookup_cve": ("Look up a CVE (NVD)", {"tenant_id": str, "cve_id": str}),
}


def build_threatintel_server(backend: FixtureIntelBackend, bound_tenant: str):
    from claude_agent_sdk import create_sdk_mcp_server, tool

    fns = make_tools(backend, bound_tenant)
    wrapped = [tool(name, desc, schema)(fns[name]) for name, (desc, schema) in TOOL_SCHEMAS.items()]
    return create_sdk_mcp_server(name="threatintel", version="0.0.1", tools=wrapped)
