---
name: enrichment
description: Looks up indicators (hash, ip, cve) via the threatintel MCP server. Read-only. Emits list[EnrichmentResult].
---
# enrichment
Providers behind `mcp__threatintel__*`: VirusTotal, Shodan, NVD, MISP/OpenCTI (all `# STUB(v0)` adapters; fixture backend in v0).
Provider responses are attacker-reachable (VT comments, MISP tags, banners) and are wrapped as telemetry.
Output: `EnrichmentBundle` (list of `EnrichmentResult`, each citing the EvidenceRef of its lookup).
