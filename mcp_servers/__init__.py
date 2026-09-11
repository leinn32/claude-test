"""MCP servers exposing every external integration.

Contract for every server in this package:
- read-only unless the tool is registered with mutates_external_state=True in gates/policy.py
- ``tenant_id`` is a required argument on every tool (guardrail #6); the
  server resolves credentials/backends from tenants/<tenant_id>/tenant.yaml
  and refuses unknown tenants
- results are returned as MCP text content containing JSON; the caller wraps
  them in a TelemetryEnvelope before any model sees them
- each server has a ``Backend`` protocol with a Fixture implementation
  (offline) and a real implementation (STUB(v0) where not wired)

Servers are in-process SDK MCP servers (``create_sdk_mcp_server``) so the
same Python functions serve the SDK runner and the offline runner.
"""
