# Stubs in v0

Every stub exposes the **real interface** and is marked `# STUB(v0):` in code. None fakes an end-to-end
"success" - the offline path is real code over fixtures; the *integrations* are stubbed.

| stub | file | real interface it mirrors | replace with |
|---|---|---|---|
| Offline model backend | `agents/common/runtime.py::OfflineRunner` | `AgentRunner.run` (same signature as `SdkRunner`) | already have `SdkRunner`; set `SOC_RUNNER=sdk` + credentials |
| Rule-based agent logic | `agents/*/agent.py::offline_impl` | one per agent; produces the same output schema the model must | model output via `SdkRunner` |
| Elastic HTTP transport | `mcp_servers/elastic/server.py::HttpElasticBackend` | `elasticsearch-py` 8.x `esql.query`/`search`/`get` | wire real client; keep read-only role |
| DuckDB Iceberg attach | `mcp_servers/lake/server.py::DuckDBLakeBackend` | `INSTALL/LOAD iceberg; ATTACH ... TYPE ICEBERG` scoped to tenant prefix | REST catalog on the CA-region bucket |
| Threat-intel adapters | `mcp_servers/threatintel/adapters.py` | VirusTotal v3, Shodan, NVD 2.0, MISP restSearch / OpenCTI GraphQL | real HTTP with per-tenant keys |
| Tracecat transport | `mcp_servers/tracecat/server.py::HttpTracecatTransport` | `POST /cases/{id}/comments` (# UNVERIFIED path) | self-hosted Tracecat API or its MCP server |
| Fixture datasets | `eval/fixtures/generate.py` | synthetic OCSF/ECS alerts + events | real replay of BOTS / Security-Datasets / Atomic Red Team (see `eval/datasets/`) |

Nothing here mutates external state. `mcp__tracecat__add_case_comment` writes to a repo-local outbox
(`runs/<run_id>/tracecat_outbox.jsonl`); that is why it is non-mutating in v0. Flip
`mutates_external_state=True` in `gates/policy.py` the moment a real transport is wired, and it is denied
until the deployment ceiling is raised.
