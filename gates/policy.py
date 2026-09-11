"""Allow/deny by (agent, tool, tenant, action_tier). Default: DENY.

A tool that is not registered here does not exist as far as any agent is
concerned. Adding a tool means adding a ToolSpec *and* a grant; both are
reviewed in PR. The PreToolUse hook (gates/human_approval/hook.py) calls
:meth:`Policy.evaluate` for every tool call, including calls made inside
subagents (verified on code.claude.com/docs/en/agent-sdk/hooks, 2026-09-11:
"agent_id and agent_type are populated when the hook fires inside a subagent"
for PreToolUse/PostToolUse).
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field

from schemas.action_proposal import ActionTier, V0_MAX_TIER

TIER_ORDER = [ActionTier.OBSERVE, ActionTier.RECOMMEND, ActionTier.LIMITED_ACTION, ActionTier.AUTONOMOUS]


@dataclass(frozen=True)
class ToolSpec:
    name: str                       # full tool name, e.g. mcp__elastic__esql_query
    tier: ActionTier                # minimum tier at which this tool may run
    mutates_external_state: bool    # True => must never run at tier <= RECOMMEND
    description: str = ""


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    tool: str
    agent: str
    tenant_id: str
    tier: ActionTier


@dataclass
class Policy:
    max_tier: ActionTier = V0_MAX_TIER
    tools: dict[str, ToolSpec] = field(default_factory=dict)
    # agent -> list of tool-name globs
    grants: dict[str, list[str]] = field(default_factory=dict)
    # tenant ids allowed to run in this deployment
    tenants: set[str] = field(default_factory=set)

    def register(self, spec: ToolSpec) -> None:
        self.tools[spec.name] = spec

    def grant(self, agent: str, *tool_globs: str) -> None:
        self.grants.setdefault(agent, []).extend(tool_globs)

    def allowed_tools_for(self, agent: str) -> list[str]:
        """Concrete tool names an agent may receive in ``allowed_tools`` / AgentDefinition.tools."""
        out: list[str] = []
        for name, spec in self.tools.items():
            d = self.evaluate(agent=agent, tool=name, tenant_id=next(iter(self.tenants), ""), tier=spec.tier)
            if d.allow:
                out.append(name)
        return sorted(out)

    def evaluate(self, *, agent: str, tool: str, tenant_id: str, tier: ActionTier | None = None) -> Decision:
        spec = self.tools.get(tool)
        eff_tier = tier or (spec.tier if spec else ActionTier.AUTONOMOUS)

        def deny(reason: str) -> Decision:
            return Decision(False, reason, tool, agent, tenant_id, eff_tier)

        if not tenant_id or tenant_id not in self.tenants:
            return deny(f"tenant '{tenant_id}' not enabled in policy (guardrail #6)")
        if spec is None:
            return deny("tool not registered in gates/policy.py (default deny)")
        if spec.mutates_external_state and TIER_ORDER.index(self.max_tier) <= TIER_ORDER.index(ActionTier.RECOMMEND):
            return deny(f"tool mutates external state; deployment ceiling is '{self.max_tier.value}'")
        if TIER_ORDER.index(spec.tier) > TIER_ORDER.index(self.max_tier):
            return deny(f"tool tier '{spec.tier.value}' exceeds ceiling '{self.max_tier.value}'")
        if TIER_ORDER.index(eff_tier) > TIER_ORDER.index(self.max_tier):
            return deny(f"requested tier '{eff_tier.value}' exceeds ceiling '{self.max_tier.value}'")
        globs = self.grants.get(agent, [])
        if not any(fnmatch.fnmatchcase(tool, g) for g in globs):
            return deny(f"agent '{agent}' has no grant for '{tool}'")
        return Decision(True, "granted", tool, agent, tenant_id, eff_tier)


# --------------------------------------------------------------------------
# v0 registry. Every tool the platform knows about is listed here, including
# the ones that are DENIED, so that the denial is explicit and testable.
# --------------------------------------------------------------------------
OBS = ActionTier.OBSERVE
REC = ActionTier.RECOMMEND
LIM = ActionTier.LIMITED_ACTION

V0_TOOLS: list[ToolSpec] = [
    # Elastic (read-only server)
    ToolSpec("mcp__elastic__get_alert", OBS, False, "fetch one detection alert by id"),
    ToolSpec("mcp__elastic__esql_query", OBS, False, "ES|QL read query (FROM/ROW/SHOW only)"),
    ToolSpec("mcp__elastic__search_events", OBS, False, "Query DSL _search, read-only"),
    # Lake (DuckDB over Iceberg/Parquet)
    ToolSpec("mcp__lake__sql_query", OBS, False, "SELECT-only DuckDB query over OCSF parquet"),
    ToolSpec("mcp__lake__list_tables", OBS, False, "list OCSF tables for tenant"),
    # Threat intel
    ToolSpec("mcp__threatintel__lookup_hash", OBS, False, "VirusTotal / MISP hash lookup"),
    ToolSpec("mcp__threatintel__lookup_ip", OBS, False, "Shodan / MISP ip lookup"),
    ToolSpec("mcp__threatintel__lookup_cve", OBS, False, "NVD CVE lookup"),
    # Tracecat
    ToolSpec("mcp__tracecat__get_case", OBS, False, "read case"),
    # Comment is the v0 recommendation sink. Transport is stubbed to a local
    # outbox (repo-local), so it does not mutate external state in v0. When
    # the real transport is wired, flip mutates_external_state=True and it
    # will be denied until the ceiling is raised to limited_action.
    ToolSpec("mcp__tracecat__add_case_comment", REC, False, "post recommendation as case comment (v0: local outbox)"),
    # Explicitly denied in v0 (registered so the denial is tested, not implied)
    ToolSpec("mcp__tracecat__update_case", LIM, True, "change case status/fields"),
    ToolSpec("mcp__tracecat__run_workflow", LIM, True, "trigger a SOAR workflow"),
    ToolSpec("mcp__elastic__update_alert_status", LIM, True, "close/ack alert in Elastic"),
    ToolSpec("mcp__edr__isolate_host", LIM, True, "network isolate endpoint"),
    ToolSpec("mcp__idp__disable_user", LIM, True, "disable identity"),
    ToolSpec("mcp__fw__block_ip", LIM, True, "add firewall block"),
]

# Built-in Claude Code tools are *not* registered: Bash, Write, Edit,
# WebFetch etc. are therefore denied for every agent by default-deny.

V0_GRANTS: dict[str, list[str]] = {
    "triage": ["mcp__elastic__get_alert", "mcp__elastic__search_events"],
    "investigation": ["mcp__elastic__*", "mcp__lake__*"],
    "investigation.log_pull": ["mcp__elastic__esql_query", "mcp__elastic__search_events", "mcp__lake__sql_query"],
    "investigation.correlate": ["mcp__elastic__search_events", "mcp__lake__sql_query"],
    "investigation.timeline": ["mcp__lake__sql_query", "mcp__elastic__esql_query"],
    "enrichment": ["mcp__threatintel__*"],
    "response_recommender": [],           # guardrail #3: no tools at all
    "reviewer": ["mcp__elastic__get_alert"],  # may re-fetch the alert to check evidence hashes; nothing else
    "report_writer": ["mcp__tracecat__get_case", "mcp__tracecat__add_case_comment"],
}


def load_default_policy(tenants: set[str] | None = None) -> Policy:
    p = Policy(max_tier=V0_MAX_TIER, tenants=set(tenants or set()))
    for spec in V0_TOOLS:
        p.register(spec)
    for agent, globs in V0_GRANTS.items():
        p.grant(agent, *globs)
    return p
