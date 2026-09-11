"""Mutating-tool denial is tested through the actual PreToolUse hook + ToolBroker,
not asserted in prose (working rules)."""
import pytest

from agents.common.runtime import ToolBroker, ToolDenied
from audit.log import AuditLog
from gates.human_approval.hook import build_hooks
from gates.policy import load_default_policy


async def _broker(tmp_path, tools=None):
    policy = load_default_policy({"integrity"})
    audit = AuditLog(tmp_path / "audit.jsonl", run_id="t", tenant_id="integrity")
    hooks = build_hooks(policy=policy, audit=audit, tenant_id="integrity", top_level_agent="pipeline")
    return ToolBroker(hooks=hooks, tools=tools or {}, tenant_id="integrity"), audit


async def _echo(args):
    return {"content": [{"type": "text", "text": "{}"}]}


async def test_mutating_tool_is_denied_by_hook(tmp_path):
    broker, audit = await _broker(tmp_path, {"mcp__edr__isolate_host": _echo})
    with pytest.raises(ToolDenied):
        await broker.call(agent="response_recommender", tool="mcp__edr__isolate_host", args={"tenant_id": "integrity", "target": "h"})
    denied = [e for e in audit.iter_events() if e.event_type == "tool_denied"]
    assert denied and denied[0].payload["tool"] == "mcp__edr__isolate_host"


async def test_missing_tenant_is_denied(tmp_path):
    broker, _ = await _broker(tmp_path, {"mcp__elastic__get_alert": _echo})
    with pytest.raises(ToolDenied, match="tenant_id is a required parameter"):
        await broker.call(agent="triage", tool="mcp__elastic__get_alert", args={"alert_id": "x"})


async def test_cross_tenant_call_is_denied(tmp_path):
    broker, _ = await _broker(tmp_path, {"mcp__elastic__get_alert": _echo})
    with pytest.raises(ToolDenied, match="cross-tenant"):
        await broker.call(agent="triage", tool="mcp__elastic__get_alert", args={"tenant_id": "acme", "alert_id": "x"})


async def test_granted_readonly_tool_allowed(tmp_path):
    broker, _ = await _broker(tmp_path, {"mcp__elastic__get_alert": _echo})
    rec = await broker.call(agent="triage", tool="mcp__elastic__get_alert", args={"tenant_id": "integrity", "alert_id": "x"})
    assert rec.evidence_ref.sha256
