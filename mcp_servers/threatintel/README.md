# mcp_servers/threatintel

Enrichment lookups. All observe-tier, all require `tenant_id` (so per-tenant API keys and per-tenant
rate limits apply, and so a tenant's IOCs are never sent under another tenant's key).

| tool | providers |
|---|---|
| `mcp__threatintel__lookup_hash` | VirusTotal, MISP/OpenCTI |
| `mcp__threatintel__lookup_ip` | Shodan, MISP/OpenCTI |
| `mcp__threatintel__lookup_cve` | NVD |

Adapters in `adapters.py` expose the real interface (`lookup(indicator) -> EnrichmentResult-shaped dict`)
and are `# STUB(v0)`. `FixtureIntelBackend` serves `eval/fixtures/enrichment/<tenant>.json`.

Enrichment responses are attacker-reachable (VT comments, MISP tags, Shodan banners). They go back to the
model only inside a TelemetryEnvelope.
