---
name: investigation
description: Deep-dive on an escalated alert. Orchestrates read-only subagents log_pull, correlate, timeline. Emits InvestigationReport.
---
# investigation

**Input:** `Alert` + `TriageResult` (both as envelopes).
**Subagents** (fresh context each, tools from `gates/policy.py`):
- `investigation.log_pull` - pulls raw events for the host/user window (`mcp__elastic__esql_query`, `mcp__elastic__search_events`, `mcp__lake__sql_query`)
- `investigation.correlate` - finds related alerts/events across hosts by user, hash, ip (`mcp__elastic__search_events`, `mcp__lake__sql_query`)
- `investigation.timeline` - orders activity from the lake (`mcp__lake__sql_query`, `mcp__elastic__esql_query`)

**Output:** `InvestigationReport` with `detection_confidence` and `response_confidence` as separate fields.
Subagent outputs are telemetry to the orchestrator (kind=`subagent_output`); they are wrapped, not trusted.
