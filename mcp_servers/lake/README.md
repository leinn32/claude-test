# mcp_servers/lake

DuckDB over OCSF-normalized Parquet/Iceberg (cold retention). Read-only.

| tool | tier |
|---|---|
| `mcp__lake__list_tables` | observe |
| `mcp__lake__sql_query` | observe (SELECT / WITH only, single statement, LIMIT enforced) |

Backend `DuckDBLakeBackend`:
- v0: registers Parquet files under `eval/fixtures/lake/<tenant>/<table>.parquet` as views; in-memory connection.
- `# STUB(v0)`: Iceberg catalog attach (`iceberg` extension, REST catalog on the Canadian-region bucket) and S3 credential
  scoping via DuckDB `CREATE SECRET` are documented in `tenants/_template/tenant.yaml` but not executed.

Isolation: one connection per tenant, views only over that tenant's prefix. No `ATTACH`, `COPY`, `INSTALL`, `LOAD`, `SET`, `PRAGMA` reach the engine.
