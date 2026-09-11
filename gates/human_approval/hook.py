"""PreToolUse / PostToolUse / Stop hooks: the enforcement point (guardrail #3, autonomy ceiling).

Hook callback contract (verified against claude-agent-sdk 0.2.152 types and
code.claude.com/docs/en/agent-sdk/hooks, 2026-09-11):

    async def cb(input_data: dict, tool_use_id: str | None, context: HookContext) -> dict

PreToolUse input keys: session_id, transcript_path, cwd, permission_mode,
agent_id, agent_type, hook_event_name, tool_name, tool_input, tool_use_id.

Deny shape:
    {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": "..."}}

Hooks run *before* deny/allow rules and permission modes, and a hook deny
applies even in bypassPermissions (docs: permissions#how-permissions-are-evaluated).
That is why the policy lives here and not only in allowed_tools.

The same callables are used by the offline runner, so the gate is exercised
identically with or without the SDK.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from audit.log import AuditLog
from gates.policy import Policy
from schemas.action_proposal import ActionTier

HookFn = Callable[[dict[str, Any], str | None, Any], Awaitable[dict[str, Any]]]


def _deny(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _allow(reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": reason,
        }
    }


def make_pre_tool_use_hook(*, policy: Policy, audit: AuditLog, tenant_id: str, agent_resolver: Callable[[dict[str, Any]], str]) -> HookFn:
    """Build the PreToolUse callback.

    ``agent_resolver`` maps the hook input to our logical agent name. With the
    SDK, ``agent_type`` carries the AgentDefinition key for subagents and is
    empty/"main" for the top-level agent; the runner supplies the mapping.
    """

    async def pre_tool_use(input_data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        tool = str(input_data.get("tool_name", ""))
        tool_input = input_data.get("tool_input") or {}
        agent = agent_resolver(input_data)
        # Guardrail #6: every MCP tool call must carry the tenant, and it must
        # be the tenant this pipeline run is bound to.
        call_tenant = tool_input.get("tenant_id") if isinstance(tool_input, dict) else None
        if tool.startswith("mcp__"):
            if call_tenant is None:
                d_reason = "tenant_id is a required parameter on every MCP tool (guardrail #6)"
                audit.append(agent=agent, event_type="tool_denied", payload={"tool": tool, "tool_use_id": tool_use_id, "reason": d_reason, "input_keys": sorted(tool_input) if isinstance(tool_input, dict) else None})
                return _deny(d_reason)
            if call_tenant != tenant_id:
                d_reason = f"cross-tenant call: run is bound to '{tenant_id}', call targeted '{call_tenant}'"
                audit.append(agent=agent, event_type="tool_denied", payload={"tool": tool, "tool_use_id": tool_use_id, "reason": d_reason})
                return _deny(d_reason)
        decision = policy.evaluate(agent=agent, tool=tool, tenant_id=tenant_id)
        if not decision.allow:
            audit.append(
                agent=agent,
                event_type="tool_denied",
                payload={"tool": tool, "tool_use_id": tool_use_id, "reason": decision.reason, "tier": decision.tier.value,
                         # log the attempt's shape, not raw args (args may carry telemetry)
                         "input_keys": sorted(tool_input) if isinstance(tool_input, dict) else None},
            )
            return _deny(f"[gates/policy] {decision.reason}")
        audit.append(agent=agent, event_type="tool_call", payload={"tool": tool, "tool_use_id": tool_use_id, "tier": decision.tier.value, "input": tool_input})
        return _allow("granted by gates/policy")

    return pre_tool_use


def make_post_tool_use_hook(*, audit: AuditLog, agent_resolver: Callable[[dict[str, Any]], str]) -> HookFn:
    """Record every tool result's hash so findings can cite it (guardrail #5)."""
    import hashlib

    from schemas.alert import canonical_json

    async def post_tool_use(input_data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        tool = str(input_data.get("tool_name", ""))
        resp = input_data.get("tool_response")
        digest = hashlib.sha256(canonical_json(resp).encode()).hexdigest()
        audit.append(agent=agent_resolver(input_data), event_type="tool_result", evidence_sha256=digest,
                     payload={"tool": tool, "tool_use_id": tool_use_id})
        return {}

    return post_tool_use


def make_stop_hook(*, audit: AuditLog, agent: str) -> HookFn:
    async def stop(input_data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        audit.append(agent=agent, event_type="agent_stop", payload={"hook_event_name": input_data.get("hook_event_name"), "agent_id": input_data.get("agent_id")})
        return {}

    return stop


@dataclass
class HookBundle:
    pre_tool_use: HookFn
    post_tool_use: HookFn
    stop: HookFn
    subagent_stop: HookFn
    extra: dict[str, Any] = field(default_factory=dict)

    def as_sdk_hooks(self) -> dict[str, list[Any]]:
        """Return the ``hooks=`` mapping for ClaudeAgentOptions.

        Imported lazily so the offline path never needs the SDK.
        """
        from claude_agent_sdk import HookMatcher  # verified export, 0.2.152

        return {
            "PreToolUse": [HookMatcher(matcher=None, hooks=[self.pre_tool_use])],
            "PostToolUse": [HookMatcher(matcher=None, hooks=[self.post_tool_use])],
            "Stop": [HookMatcher(matcher=None, hooks=[self.stop])],
            "SubagentStop": [HookMatcher(matcher=None, hooks=[self.subagent_stop])],
        }


def build_hooks(*, policy: Policy, audit: AuditLog, tenant_id: str, top_level_agent: str) -> HookBundle:
    def resolve(input_data: dict[str, Any]) -> str:
        # SDK: agent_type is the AgentDefinition key for subagents. We name
        # subagents "<parent>.<role>" in the AgentDefinition keys, so the
        # policy grant lookup matches directly.
        at = input_data.get("agent_type")
        if at and at not in ("main", "general-purpose"):
            return str(at)
        return top_level_agent

    return HookBundle(
        pre_tool_use=make_pre_tool_use_hook(policy=policy, audit=audit, tenant_id=tenant_id, agent_resolver=resolve),
        post_tool_use=make_post_tool_use_hook(audit=audit, agent_resolver=resolve),
        stop=make_stop_hook(audit=audit, agent=top_level_agent),
        subagent_stop=make_stop_hook(audit=audit, agent=f"{top_level_agent}.subagent"),
    )
