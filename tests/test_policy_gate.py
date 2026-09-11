import pytest

from gates.policy import load_default_policy
from schemas.action_proposal import ActionTier


@pytest.fixture
def policy():
    return load_default_policy({"integrity"})


def test_unknown_tool_denied_by_default(policy):
    d = policy.evaluate(agent="triage", tool="mcp__evil__do_stuff", tenant_id="integrity")
    assert not d.allow and "not registered" in d.reason


def test_builtin_tools_denied(policy):
    for tool in ("Bash", "Write", "Edit", "WebFetch"):
        d = policy.evaluate(agent="investigation", tool=tool, tenant_id="integrity")
        assert not d.allow


def test_mutating_tools_denied_at_v0_ceiling(policy):
    for tool in ("mcp__edr__isolate_host", "mcp__idp__disable_user", "mcp__fw__block_ip",
                 "mcp__tracecat__update_case", "mcp__elastic__update_alert_status"):
        d = policy.evaluate(agent="response_recommender", tool=tool, tenant_id="integrity")
        assert not d.allow, tool


def test_response_recommender_has_no_tools(policy):
    assert policy.allowed_tools_for("response_recommender") == []


def test_triage_is_read_only(policy):
    allowed = policy.allowed_tools_for("triage")
    assert allowed and all("update" not in t and "isolate" not in t for t in allowed)


def test_unknown_tenant_denied(policy):
    d = policy.evaluate(agent="triage", tool="mcp__elastic__get_alert", tenant_id="acme")
    assert not d.allow and "not enabled" in d.reason


def test_agent_without_grant_denied(policy):
    d = policy.evaluate(agent="triage", tool="mcp__lake__sql_query", tenant_id="integrity")
    assert not d.allow  # triage has no lake grant


def test_comment_allowed_at_recommend(policy):
    d = policy.evaluate(agent="report_writer", tool="mcp__tracecat__add_case_comment", tenant_id="integrity")
    assert d.allow
