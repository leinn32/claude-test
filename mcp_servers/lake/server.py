"""DuckDB-over-Iceberg read-only MCP server."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from mcp_servers.common import mcp_error, mcp_text, require_tenant

_SELECT_ONLY = re.compile(r"^\s*(SELECT|WITH)\b", re.IGNORECASE)
_FORBIDDEN = re.compile(
    r"\b(ATTACH|DETACH|COPY|INSTALL|LOAD|SET|RESET|PRAGMA|CREATE|DROP|ALTER|INSERT|UPDATE|DELETE|EXPORT|IMPORT|CALL|read_csv|read_parquet|read_json|glob|httpfs)\b",
    re.IGNORECASE,
)
MAX_ROWS = 500


def is_readonly_sql(sql: str) -> bool:
    if ";" in sql.strip().rstrip(";"):
        return False  # multi-statement
    return bool(_SELECT_ONLY.match(sql)) and not _FORBIDDEN.search(sql)


class DuckDBLakeBackend:
    def __init__(self, root: str | Path, tenant_id: str):
        import duckdb  # 1.5.x installed; API used: connect(), execute(), fetchall(), description

        self.tenant_id = tenant_id
        self.root = Path(root) / tenant_id
        self.con = duckdb.connect(database=":memory:")
        self.tables: list[str] = []
        if self.root.exists():
            for pq in sorted(self.root.glob("*.parquet")):
                name = pq.stem
                # Path comes from tenant config (trusted), never from the model. Inlined
                # because DuckDB cannot bind a parameter in CREATE VIEW; single quotes escaped.
                safe = str(pq).replace("'", "''")
                self.con.execute(f'CREATE VIEW "{name}" AS SELECT * FROM read_parquet(\'{safe}\')')
                self.tables.append(name)
        # Freeze: after views are created, the engine only sees validated SELECTs.
        # STUB(v0): for Iceberg, replace the loop with
        #   INSTALL iceberg; LOAD iceberg; ATTACH '<catalog>' AS lake (TYPE ICEBERG, ...)
        # scoped to tenant namespace; executed here, never by the model.

    def list_tables(self) -> list[str]:
        return list(self.tables)

    def query(self, sql: str) -> tuple[list[str], list[list[Any]]]:
        cur = self.con.execute(f"SELECT * FROM ({sql.rstrip(';')}) AS q LIMIT {MAX_ROWS}")
        cols = [d[0] for d in cur.description]
        rows = [list(r) for r in cur.fetchall()]
        return cols, rows


def make_tools(backend: DuckDBLakeBackend, bound_tenant: str) -> dict[str, Any]:
    async def list_tables(args: dict[str, Any]) -> dict[str, Any]:
        try:
            require_tenant(args, bound_tenant)
        except PermissionError as e:
            return mcp_error(str(e))
        return mcp_text({"tables": backend.list_tables()})

    async def sql_query(args: dict[str, Any]) -> dict[str, Any]:
        try:
            require_tenant(args, bound_tenant)
        except PermissionError as e:
            return mcp_error(str(e))
        sql = str(args.get("sql", ""))
        if not is_readonly_sql(sql):
            return mcp_error("rejected: single SELECT/WITH statement only")
        try:
            cols, rows = backend.query(sql)
        except Exception as e:  # duckdb errors are surfaced as data, not raised into the agent
            return mcp_error(f"query failed: {type(e).__name__}: {e}")
        return mcp_text({"sql": sql, "columns": cols, "row_count": len(rows), "rows": rows})

    return {"list_tables": list_tables, "sql_query": sql_query}


TOOL_SCHEMAS = {
    "list_tables": ("List OCSF tables available in the tenant lake", {"tenant_id": str}),
    "sql_query": ("Run a read-only SELECT over the tenant lake (DuckDB)", {"tenant_id": str, "sql": str}),
}


def build_lake_server(backend: DuckDBLakeBackend, bound_tenant: str):
    from claude_agent_sdk import create_sdk_mcp_server, tool

    fns = make_tools(backend, bound_tenant)
    wrapped = [tool(name, desc, schema)(fns[name]) for name, (desc, schema) in TOOL_SCHEMAS.items()]
    return create_sdk_mcp_server(name="lake", version="0.0.1", tools=wrapped)
