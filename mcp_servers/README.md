# mcp_servers/

Every external integration as an in-process SDK MCP server. Read-only unless a tool is registered
`mutates_external_state=True`. `tenant_id` required on every tool. Backends have a Fixture (offline)
implementation and a real one (mostly `# STUB(v0)`). See each subdir's README.
