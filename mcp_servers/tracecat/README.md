# mcp_servers/tracecat

Case management spine. Agents never write to client systems; they write to Tracecat, and Tracecat workflows
(human-approved) act.

| tool | tier | v0 |
|---|---|---|
| `mcp__tracecat__get_case` | observe | fixture read |
| `mcp__tracecat__add_case_comment` | recommend | **transport stubbed to a local outbox** (`runs/<run_id>/tracecat_outbox.jsonl`) |
| `mcp__tracecat__update_case` | limited_action | registered, denied |
| `mcp__tracecat__run_workflow` | limited_action | registered, denied |

`HttpTracecatTransport` is `# STUB(v0)`: it targets Tracecat's REST API (`POST /cases/{id}/comments`).
# UNVERIFIED: exact Tracecat API path/version; confirm against the self-hosted instance's OpenAPI before v1.
Tracecat also ships an MCP server; if we adopt it, this server becomes a thin policy wrapper in front of it
(the tenant_id requirement and tier gating stay here).
