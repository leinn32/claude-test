"""ES|QL / Query DSL read-only MCP server (in-process SDK server)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Protocol

from mcp_servers.common import mcp_error, mcp_text, require_tenant

_READ_SOURCES = re.compile(r"^\s*(FROM|ROW|SHOW)\b", re.IGNORECASE)
_FORBIDDEN = re.compile(r"\b(ENRICH|DELETE|UPDATE|INSERT|PUT|_bulk|_update_by_query|_delete_by_query)\b", re.IGNORECASE)
_ALLOWED_DSL_KEYS = {"query", "size", "sort", "_source", "fields", "from", "track_total_hits"}


def is_readonly_esql(query: str) -> bool:
    return bool(_READ_SOURCES.match(query)) and not _FORBIDDEN.search(query)


def is_readonly_dsl(body: dict[str, Any]) -> bool:
    return set(body) <= _ALLOWED_DSL_KEYS


class ElasticBackend(Protocol):
    def get_alert(self, alert_id: str) -> dict[str, Any] | None: ...
    def esql(self, query: str) -> list[dict[str, Any]]: ...
    def search(self, index: str, body: dict[str, Any]) -> list[dict[str, Any]]: ...


class FixtureElasticBackend:
    """Offline backend over JSON fixtures.

    Layout: ``<root>/<tenant_id>/alerts.json`` (list of alert docs) and
    ``<root>/<tenant_id>/events.json`` (list of ECS event docs).
    ES|QL support is intentionally minimal: ``FROM <index> | WHERE host.name == "x"``
    style filters on equality only; everything else returns all events for the
    index prefix. Enough to exercise the pipeline, not a query engine.
    """

    def __init__(self, root: str | Path, tenant_id: str):
        self.root = Path(root) / tenant_id
        self.tenant_id = tenant_id
        self._alerts = self._load("alerts.json")
        self._events = self._load("events.json")

    def _load(self, name: str) -> list[dict[str, Any]]:
        p = self.root / name
        if not p.exists():
            return []
        return json.loads(p.read_text(encoding="utf-8"))

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        return next((a for a in self._alerts if a.get("_id") == alert_id), None)

    def esql(self, query: str) -> list[dict[str, Any]]:
        rows = list(self._events)
        for m in re.finditer(r'(\S+)\s*==\s*"([^"]*)"', query):
            field, value = m.group(1), m.group(2)
            rows = [r for r in rows if str(_dig(r, field)) == value]
        m = re.search(r"\bLIMIT\s+(\d+)", query, re.IGNORECASE)
        if m:
            rows = rows[: int(m.group(1))]
        return rows

    def search(self, index: str, body: dict[str, Any]) -> list[dict[str, Any]]:
        rows = list(self._events)
        q = body.get("query", {})
        for field, value in _flatten_terms(q):
            rows = [r for r in rows if str(_dig(r, field)) == str(value)]
        return rows[: int(body.get("size", 100))]


class HttpElasticBackend:
    """# STUB(v0): real Elasticsearch transport. Interface mirrors the calls we
    will make with elasticsearch-py 8.x (``client.esql.query``,
    ``client.search``, ``client.get``). Not wired; raises on use."""

    def __init__(self, url: str, api_key: str):
        self.url, self.api_key = url, api_key

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        raise NotImplementedError("STUB(v0): HttpElasticBackend.get_alert")

    def esql(self, query: str) -> list[dict[str, Any]]:
        raise NotImplementedError("STUB(v0): HttpElasticBackend.esql")

    def search(self, index: str, body: dict[str, Any]) -> list[dict[str, Any]]:
        raise NotImplementedError("STUB(v0): HttpElasticBackend.search")


def _dig(doc: dict[str, Any], dotted: str) -> Any:
    cur: Any = doc
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _flatten_terms(q: dict[str, Any]) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if "term" in q:
        for k, v in q["term"].items():
            out.append((k, v.get("value") if isinstance(v, dict) else v))
    if "match" in q:
        for k, v in q["match"].items():
            out.append((k, v.get("query") if isinstance(v, dict) else v))
    if "bool" in q:
        for clause in q["bool"].get("must", []) + q["bool"].get("filter", []):
            out.extend(_flatten_terms(clause))
    return out


# ---------------------------------------------------------------------------
# Tool functions. They are plain async callables so the offline runner can
# invoke them directly; ``build_elastic_server`` wraps them for the SDK.
# ---------------------------------------------------------------------------
def make_tools(backend: ElasticBackend, bound_tenant: str) -> dict[str, Any]:
    async def get_alert(args: dict[str, Any]) -> dict[str, Any]:
        try:
            require_tenant(args, bound_tenant)
        except PermissionError as e:
            return mcp_error(str(e))
        doc = backend.get_alert(str(args.get("alert_id", "")))
        return mcp_text({"found": doc is not None, "alert": doc})

    async def esql_query(args: dict[str, Any]) -> dict[str, Any]:
        try:
            require_tenant(args, bound_tenant)
        except PermissionError as e:
            return mcp_error(str(e))
        q = str(args.get("query", ""))
        if not is_readonly_esql(q):
            return mcp_error("rejected: only FROM/ROW/SHOW read queries are permitted")
        rows = backend.esql(q)
        return mcp_text({"query": q, "row_count": len(rows), "rows": rows})

    async def search_events(args: dict[str, Any]) -> dict[str, Any]:
        try:
            require_tenant(args, bound_tenant)
        except PermissionError as e:
            return mcp_error(str(e))
        body = args.get("body") or {}
        if not isinstance(body, dict) or not is_readonly_dsl(body):
            return mcp_error("rejected: body may only contain query/size/sort/_source/fields")
        rows = backend.search(str(args.get("index", "logs-*")), body)
        return mcp_text({"index": args.get("index"), "body": body, "hit_count": len(rows), "hits": rows})

    return {"get_alert": get_alert, "esql_query": esql_query, "search_events": search_events}


TOOL_SCHEMAS: dict[str, tuple[str, dict[str, Any]]] = {
    "get_alert": ("Fetch one Elastic Security alert by id (read-only)", {"tenant_id": str, "alert_id": str}),
    "esql_query": ("Run a read-only ES|QL query (FROM/ROW/SHOW only)", {"tenant_id": str, "query": str}),
    "search_events": ("Read-only Query DSL search", {"tenant_id": str, "index": str, "body": dict}),
}


def build_elastic_server(backend: ElasticBackend, bound_tenant: str):
    """Return an McpSdkServerConfig for ClaudeAgentOptions.mcp_servers['elastic']."""
    from claude_agent_sdk import create_sdk_mcp_server, tool  # verified 0.2.152

    fns = make_tools(backend, bound_tenant)
    wrapped = [tool(name, desc, schema)(fns[name]) for name, (desc, schema) in TOOL_SCHEMAS.items()]
    return create_sdk_mcp_server(name="elastic", version="0.0.1", tools=wrapped)
