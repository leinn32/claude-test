# mcp_servers/elastic

Read-only Elastic Security access. Tools (all require `tenant_id`):

| tool | tier | notes |
|---|---|---|
| `mcp__elastic__get_alert` | observe | one `.alerts-security.alerts-*` doc by `_id` |
| `mcp__elastic__esql_query` | observe | ES\|QL; only `FROM`/`ROW`/`SHOW` sources, no `\| ENRICH` policies that write |
| `mcp__elastic__search_events` | observe | Query DSL `_search`; body is validated to contain only `query`/`size`/`sort`/`_source`/`fields` |
| `mcp__elastic__update_alert_status` | limited_action | **registered as denied** in v0 |

Backends: `FixtureElasticBackend` (reads `eval/fixtures/events/<tenant>/*.json`) and
`HttpElasticBackend` (`# STUB(v0)`: real client not wired; interface matches `elasticsearch-py` 8.x calls we will use).

Read-only guarantee is enforced in the server (statement validation) *and* at the credential
level (tenant config expects an API key with `read` privileges only; see `tenants/_template`).
