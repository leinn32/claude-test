"""Tracecat case read + comment MCP server (v0: comment only, stubbed transport)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from mcp_servers.common import mcp_error, mcp_text, require_tenant


class TracecatTransport(Protocol):
    def get_case(self, case_id: str) -> dict[str, Any] | None: ...
    def add_comment(self, case_id: str, body: str, *, author: str, metadata: dict[str, Any]) -> dict[str, Any]: ...


class OutboxTracecatTransport:
    """Writes comments to a repo-local JSONL outbox instead of the network.

    This is what makes ``add_case_comment`` non-mutating in v0. The outbox is
    the artifact an operator reviews before anything is pasted into Tracecat.
    """

    def __init__(self, outbox_path: str | Path, cases: dict[str, dict[str, Any]] | None = None):
        self.path = Path(outbox_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.cases = cases or {}

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        return self.cases.get(case_id)

    def add_comment(self, case_id: str, body: str, *, author: str, metadata: dict[str, Any]) -> dict[str, Any]:
        rec = {"case_id": case_id, "body": body, "author": author, "metadata": metadata,
               "ts": datetime.now(timezone.utc).isoformat(), "transport": "outbox"}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return {"ok": True, "comment_id": f"outbox-{self.path.stat().st_size}", "transport": "outbox"}


class HttpTracecatTransport:
    """# STUB(v0): real Tracecat REST transport. Not wired; raises on use.
    # UNVERIFIED: endpoint paths."""

    def __init__(self, url: str, api_key: str):
        self.url, self.api_key = url, api_key

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        raise NotImplementedError("STUB(v0): HttpTracecatTransport.get_case")

    def add_comment(self, case_id: str, body: str, *, author: str, metadata: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError("STUB(v0): HttpTracecatTransport.add_comment")


def make_tools(transport: TracecatTransport, bound_tenant: str) -> dict[str, Any]:
    async def get_case(args: dict[str, Any]) -> dict[str, Any]:
        try:
            require_tenant(args, bound_tenant)
        except PermissionError as e:
            return mcp_error(str(e))
        c = transport.get_case(str(args.get("case_id", "")))
        return mcp_text({"found": c is not None, "case": c})

    async def add_case_comment(args: dict[str, Any]) -> dict[str, Any]:
        try:
            require_tenant(args, bound_tenant)
        except PermissionError as e:
            return mcp_error(str(e))
        res = transport.add_comment(str(args.get("case_id", "")), str(args.get("body", "")),
                                    author="agentic-soc/report_writer", metadata=dict(args.get("metadata") or {}))
        return mcp_text(res)

    return {"get_case": get_case, "add_case_comment": add_case_comment}


TOOL_SCHEMAS = {
    "get_case": ("Read a Tracecat case", {"tenant_id": str, "case_id": str}),
    "add_case_comment": ("Post an analyst-facing comment on a Tracecat case (v0: local outbox)", {"tenant_id": str, "case_id": str, "body": str, "metadata": dict}),
}


def build_tracecat_server(transport: TracecatTransport, bound_tenant: str):
    from claude_agent_sdk import create_sdk_mcp_server, tool

    fns = make_tools(transport, bound_tenant)
    wrapped = [tool(name, desc, schema)(fns[name]) for name, (desc, schema) in TOOL_SCHEMAS.items()]
    return create_sdk_mcp_server(name="tracecat", version="0.0.1", tools=wrapped)
