"""Runner abstraction: the same agent code runs against the SDK or offline.

``ToolBroker`` is the offline analogue of the SDK tool loop: every call goes
PreToolUse hook -> tool fn -> PostToolUse hook, so policy denials and evidence
hashes are exercised identically. ``SdkRunner`` builds ClaudeAgentOptions from
the same policy, hooks and MCP servers.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Protocol

from pydantic import BaseModel

from agents.common.cost import CostLedger, Usage, estimate_tokens, price_usage
from audit.log import AuditLog
from gates.human_approval.hook import HookBundle
from schemas.alert import canonical_json
from schemas.investigation import EvidenceRef

ToolFn = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


class ToolDenied(PermissionError):
    pass


@dataclass
class ToolCallRecord:
    tool: str
    args: dict[str, Any]
    result: dict[str, Any]
    sha256: str
    evidence_ref: EvidenceRef


@dataclass
class ToolBroker:
    """Routes tool calls through the hook bundle. Used offline and by tests."""
    hooks: HookBundle
    tools: dict[str, ToolFn]          # full name -> fn, e.g. mcp__elastic__esql_query
    tenant_id: str
    session_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    calls: list[ToolCallRecord] = field(default_factory=list)
    _ref_counter: int = 0

    async def call(self, *, agent: str, tool: str, args: dict[str, Any]) -> ToolCallRecord:
        tool_use_id = f"toolu_{uuid.uuid4().hex[:12]}"
        hook_input = {
            "session_id": self.session_id, "transcript_path": "", "cwd": "", "permission_mode": "dontAsk",
            "agent_id": agent, "agent_type": agent, "hook_event_name": "PreToolUse",
            "tool_name": tool, "tool_input": dict(args), "tool_use_id": tool_use_id,
        }
        decision = await self.hooks.pre_tool_use(hook_input, tool_use_id, None)
        hso = decision.get("hookSpecificOutput", {})
        if hso.get("permissionDecision") != "allow":
            raise ToolDenied(hso.get("permissionDecisionReason", "denied"))
        fn = self.tools.get(tool)
        if fn is None:
            raise ToolDenied(f"tool '{tool}' not mounted")
        result = await fn(dict(args))
        await self.hooks.post_tool_use({**hook_input, "hook_event_name": "PostToolUse", "tool_response": result}, tool_use_id, None)
        digest = hashlib.sha256(canonical_json(result).encode()).hexdigest()
        self._ref_counter += 1
        ref = EvidenceRef(ref_id=f"ev-{self._ref_counter:04d}", source=tool.split("__")[1] if "__" in tool else tool,
                          query=canonical_json(args), sha256=digest, retrieved_at=datetime.now(timezone.utc),
                          tool=tool, produced_by=agent)
        rec = ToolCallRecord(tool=tool, args=dict(args), result=result, sha256=digest, evidence_ref=ref)
        self.calls.append(rec)
        return rec


def parse_tool_json(rec: ToolCallRecord) -> Any:
    """MCP text result -> python object."""
    for block in rec.result.get("content", []):
        if block.get("type") == "text":
            return json.loads(block["text"])
    return None


@dataclass
class RunContext:
    tenant_id: str
    run_id: str
    audit: AuditLog
    broker: ToolBroker
    ledger: CostLedger
    model: str
    mode: str  # "offline" | "sdk"


class AgentRunner(Protocol):
    """One agent turn: system prompt + prompt -> validated output model."""

    async def run(self, *, ctx: RunContext, agent: str, system_prompt: str, prompt: str,
                  output_model: type[BaseModel], offline_impl: Callable[[], Awaitable[BaseModel]],
                  sdk_options_extra: dict[str, Any] | None = None) -> BaseModel: ...


class OfflineRunner:
    """Deterministic stand-in for the model. # STUB(v0): offline model backend.

    It calls the agent's ``offline_impl`` (rule-based logic living next to the
    prompt) and books estimated tokens so cost plumbing is exercised.
    """

    async def run(self, *, ctx, agent, system_prompt, prompt, output_model, offline_impl, sdk_options_extra=None):
        out = await offline_impl()
        if not isinstance(out, output_model):
            out = output_model.model_validate(out)
        text = out.model_dump_json()
        u = Usage(input_tokens=estimate_tokens(system_prompt + prompt), output_tokens=estimate_tokens(text), estimated=True, model="offline")
        ctx.ledger.record(agent, u)
        ctx.audit.append(agent=agent, event_type="agent_output", model="offline", payload={"schema": output_model.__name__, "output_sha256": hashlib.sha256(text.encode()).hexdigest(), "usage": u.as_dict()})
        return out


class SdkRunner:
    """Runs one agent turn through ``claude_agent_sdk.query``.

    Verified option keys (0.2.152): system_prompt, allowed_tools, disallowed_tools,
    permission_mode, hooks, mcp_servers, agents, output_format, max_turns,
    max_budget_usd, model, setting_sources, env.
    # UNVERIFIED: not executed in this session (no API credentials available).
    """

    def __init__(self, *, mcp_servers: dict[str, Any], hooks_sdk: dict[str, list[Any]], allowed_tools_by_agent: dict[str, list[str]],
                 agent_definitions: dict[str, Any] | None = None, max_turns: int = 12, max_budget_usd: float = 0.5):
        self.mcp_servers = mcp_servers
        self.hooks_sdk = hooks_sdk
        self.allowed_tools_by_agent = allowed_tools_by_agent
        self.agent_definitions = agent_definitions or {}
        self.max_turns = max_turns
        self.max_budget_usd = max_budget_usd

    async def run(self, *, ctx, agent, system_prompt, prompt, output_model, offline_impl, sdk_options_extra=None):
        from claude_agent_sdk import AssistantMessage, ClaudeAgentOptions, ResultMessage, query

        allowed = list(self.allowed_tools_by_agent.get(agent, []))
        extra = sdk_options_extra or {}
        subagents = extra.get("agents")
        if subagents:
            allowed.append("Agent")  # subagent invocation tool name in 0.2.x ("Task" before CLI 2.1.63)
        options = ClaudeAgentOptions(
            system_prompt=system_prompt,
            allowed_tools=allowed,
            # Built-ins are removed from the tool set entirely (deny rule semantics, permissions doc).
            disallowed_tools=["Bash", "Write", "Edit", "MultiEdit", "NotebookEdit", "WebFetch", "WebSearch", "Read", "Glob", "Grep", "TodoWrite", "KillShell", "BashOutput"],
            permission_mode="dontAsk",           # anything not pre-approved is denied, never prompted
            hooks=self.hooks_sdk,
            mcp_servers=self.mcp_servers,
            agents=subagents,
            output_format={"type": "json_schema", "schema": output_model.model_json_schema()},
            max_turns=self.max_turns,
            max_budget_usd=self.max_budget_usd,
            model=ctx.model,
            setting_sources=[],                  # UNVERIFIED: [] intended to load no user/project settings, no CLAUDE.md into agent context
            env={"CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH": "1", "CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS": "1"},
        )
        structured: Any = None
        seen_ids: set[str] = set()
        per_sub: dict[str, Usage] = {}
        async for msg in query(prompt=prompt, options=options):
            if isinstance(msg, AssistantMessage) and msg.usage and msg.message_id and msg.message_id not in seen_ids:
                seen_ids.add(msg.message_id)
                key = f"{agent}.subagent:{msg.parent_tool_use_id}" if msg.parent_tool_use_id else agent
                u = per_sub.setdefault(key, Usage(model=msg.model))
                u.input_tokens += int(msg.usage.get("input_tokens", 0))
                u.cache_read_input_tokens += int(msg.usage.get("cache_read_input_tokens", 0))
                u.cache_creation_input_tokens += int(msg.usage.get("cache_creation_input_tokens", 0))
            if isinstance(msg, ResultMessage):
                structured = msg.structured_output
                total = Usage(model=ctx.model)
                if msg.model_usage:
                    for m, mu in msg.model_usage.items():
                        total.input_tokens += int(mu.get("inputTokens", 0))
                        total.output_tokens += int(mu.get("outputTokens", 0))
                        total.cache_read_input_tokens += int(mu.get("cacheReadInputTokens", 0))
                        total.cache_creation_input_tokens += int(mu.get("cacheCreationInputTokens", 0))
                        total.model = m
                total.usd = float(msg.total_cost_usd) if msg.total_cost_usd is not None else price_usage(total.model or ctx.model, total)
                ctx.ledger.record(agent, total)
                for k, u in per_sub.items():
                    if k != agent:
                        ctx.ledger.record(k, u)  # token-only attribution for subagents; USD is on the parent total
                ctx.audit.append(agent=agent, event_type="agent_output", model=total.model, payload={
                    "schema": output_model.__name__, "session_id": msg.session_id, "subtype": msg.subtype,
                    "num_turns": msg.num_turns, "usage": total.as_dict(), "permission_denials": msg.permission_denials})
                if msg.subtype != "success" or structured is None:
                    raise RuntimeError(f"agent '{agent}' ended with subtype={msg.subtype} and no structured output")
        return output_model.model_validate(structured)
