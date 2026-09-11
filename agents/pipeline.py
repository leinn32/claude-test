"""End-to-end path: alert -> triage -> investigation -> enrichment -> response_recommender -> reviewer -> report_writer -> Tracecat -> audit.

Wires policy, hooks, MCP servers and the runner for one tenant and one alert.
"""
from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agents.common.cost import CostLedger
from agents.common.runtime import OfflineRunner, RunContext, SdkRunner, ToolBroker
from agents.enrichment import agent as enrichment
from agents.enrichment.agent import EnrichmentBundle
from agents.investigation import agent as investigation
from agents.report_writer import agent as report_writer
from agents.response_recommender import agent as response_recommender
from agents.reviewer import agent as reviewer
from agents.triage import agent as triage
from audit.log import AuditLog
from gates.human_approval.hook import build_hooks
from gates.policy import Policy, load_default_policy
from mcp_servers.elastic.server import FixtureElasticBackend, make_tools as elastic_tools
from mcp_servers.lake.server import DuckDBLakeBackend, make_tools as lake_tools
from mcp_servers.threatintel.server import FixtureIntelBackend, make_tools as intel_tools
from mcp_servers.tracecat.server import OutboxTracecatTransport, make_tools as tracecat_tools
from schemas.action_proposal import ActionProposal
from schemas.alert import Alert
from schemas.investigation import InvestigationReport, TriageResult, Verdict
from schemas.report import CaseReport
from schemas.review import ReviewVerdict
from tenants.loader import TenantConfig, load_tenant

REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class PipelineResult:
    run_id: str
    alert: Alert
    triage: TriageResult
    investigation: InvestigationReport | None
    enrichment: EnrichmentBundle | None
    proposal: ActionProposal | None
    review: ReviewVerdict | None
    report: CaseReport | None
    ledger: CostLedger
    audit_path: Path
    outbox_path: Path
    mode: str

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id, "alert_id": self.alert.alert_id, "mode": self.mode,
            "verdict": self.triage.verdict.value,
            "detection_confidence": (self.investigation or self.triage).detection_confidence,
            "response_confidence": self.proposal.response_confidence if self.proposal else None,
            "action": self.proposal.action if self.proposal else None,
            "requires_human": self.proposal.requires_human if self.proposal else None,
            "reviewer_approved": self.review.approved if self.review else None,
            "injection_flags": len(self.triage.injection_flags) + (len(self.investigation.injection_flags) if self.investigation else 0) + (len(self.enrichment.injection_flags) if self.enrichment else 0),
            "cost": self.ledger.total().as_dict(),
        }


def mount_tools(tenant: TenantConfig, run_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (flat tool map for the broker, MCP server configs for the SDK)."""
    ev_root = REPO_ROOT / tenant.fixtures.get("events", "eval/fixtures/events")
    lake_root = REPO_ROOT / tenant.fixtures.get("lake", "eval/fixtures/lake")
    intel_root = REPO_ROOT / tenant.fixtures.get("enrichment", "eval/fixtures/enrichment")
    backends = {
        "elastic": FixtureElasticBackend(ev_root, tenant.tenant_id),   # STUB(v0): HttpElasticBackend when SOC_LIVE_BACKENDS=1
        "lake": DuckDBLakeBackend(lake_root, tenant.tenant_id),
        "threatintel": FixtureIntelBackend(intel_root, tenant.tenant_id),
        "tracecat": OutboxTracecatTransport(run_dir / "tracecat_outbox.jsonl"),
    }
    flat: dict[str, Any] = {}
    for server, fns in (("elastic", elastic_tools(backends["elastic"], tenant.tenant_id)),
                        ("lake", lake_tools(backends["lake"], tenant.tenant_id)),
                        ("threatintel", intel_tools(backends["threatintel"], tenant.tenant_id)),
                        ("tracecat", tracecat_tools(backends["tracecat"], tenant.tenant_id))):
        for name, fn in fns.items():
            flat[f"mcp__{server}__{name}"] = fn
    sdk_servers: dict[str, Any] = {}
    if os.environ.get("SOC_RUNNER", "offline") == "sdk":
        from mcp_servers.elastic.server import build_elastic_server
        from mcp_servers.lake.server import build_lake_server
        from mcp_servers.threatintel.server import build_threatintel_server
        from mcp_servers.tracecat.server import build_tracecat_server
        sdk_servers = {
            "elastic": build_elastic_server(backends["elastic"], tenant.tenant_id),
            "lake": build_lake_server(backends["lake"], tenant.tenant_id),
            "threatintel": build_threatintel_server(backends["threatintel"], tenant.tenant_id),
            "tracecat": build_tracecat_server(backends["tracecat"], tenant.tenant_id),
        }
    return flat, sdk_servers


async def run_alert(alert: Alert, *, tenant_id: str | None = None, mode: str | None = None, runs_root: Path | None = None,
                    policy: Policy | None = None, model: str | None = None) -> PipelineResult:
    tenant_id = tenant_id or alert.tenant_id
    if alert.tenant_id != tenant_id:
        raise PermissionError(f"alert belongs to tenant '{alert.tenant_id}', pipeline bound to '{tenant_id}' (guardrail #6)")
    tenant = load_tenant(tenant_id)
    mode = mode or os.environ.get("SOC_RUNNER", "offline")
    model = model or os.environ.get("SOC_MODEL", "claude-sonnet-5")
    run_id = f"{alert.alert_id}-{uuid.uuid4().hex[:8]}"
    run_dir = (runs_root or REPO_ROOT / "runs") / tenant_id / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    policy = policy or load_default_policy({tenant_id})
    audit = AuditLog(run_dir / "audit.jsonl", run_id=run_id, tenant_id=tenant_id)
    audit.append(agent="pipeline", event_type="pipeline", payload={"stage": "start", "alert_id": alert.alert_id, "alert_sha256": alert.raw_sha256, "mode": mode, "model": model})
    flat_tools, sdk_servers = mount_tools(tenant, run_dir)
    hooks = build_hooks(policy=policy, audit=audit, tenant_id=tenant_id, top_level_agent="pipeline")
    broker = ToolBroker(hooks=hooks, tools=flat_tools, tenant_id=tenant_id)
    ledger = CostLedger(alert_id=alert.alert_id)
    ctx = RunContext(tenant_id=tenant_id, run_id=run_id, audit=audit, broker=broker, ledger=ledger, model=model, mode=mode)

    if mode == "sdk":
        # One SdkRunner per agent so the hook resolver attributes top-level calls to the right role.
        def runner_for(agent_name: str) -> SdkRunner:
            h = build_hooks(policy=policy, audit=audit, tenant_id=tenant_id, top_level_agent=agent_name)
            return SdkRunner(mcp_servers=sdk_servers, hooks_sdk=h.as_sdk_hooks(),
                             allowed_tools_by_agent={a: policy.allowed_tools_for(a) for a in policy.grants},
                             max_budget_usd=float(os.environ.get("SOC_MAX_BUDGET_USD_PER_ALERT", "0.5")))
    else:
        _off = OfflineRunner()

        def runner_for(agent_name: str):  # type: ignore[misc]
            return _off

    t = await triage.run(ctx, runner_for("triage"), alert)
    audit.append(agent="pipeline", event_type="pipeline", payload={"stage": "triage_done", "verdict": t.verdict.value, "detection_confidence": t.detection_confidence})
    inv = enr = prop = rev = rep = None
    if t.escalate_to_investigation or t.verdict is Verdict.BENIGN:
        # v0: benign alerts also go through the full chain so the eval scores the whole path;
        # in v1 a confident benign short-circuits to report_writer.
        inv = await investigation.run(ctx, runner_for("investigation"), alert, t, policy=policy)
        enr = await enrichment.run(ctx, runner_for("enrichment"), alert)
        prop = await response_recommender.run(ctx, runner_for("response_recommender"), inv, enr, alert.host, alert.user)
        rev = await reviewer.run(ctx, runner_for("reviewer"), alert, t, inv, enr, prop)
        rep = await report_writer.run(ctx, runner_for("report_writer"), inv, prop, rev)
    audit.append(agent="pipeline", event_type="pipeline", payload={"stage": "end", "cost": ledger.as_dict(), "reviewer_approved": rev.approved if rev else None})
    (run_dir / "result.json").write_text(_dump_result(t, inv, enr, prop, rev, rep, ledger), encoding="utf-8")
    return PipelineResult(run_id=run_id, alert=alert, triage=t, investigation=inv, enrichment=enr, proposal=prop, review=rev, report=rep,
                          ledger=ledger, audit_path=run_dir / "audit.jsonl", outbox_path=run_dir / "tracecat_outbox.jsonl", mode=mode)


def _dump_result(t, inv, enr, prop, rev, rep, ledger) -> str:
    import json
    return json.dumps({
        "triage": t.model_dump(mode="json"), "investigation": inv.model_dump(mode="json") if inv else None,
        "enrichment": enr.model_dump(mode="json") if enr else None, "proposal": prop.model_dump(mode="json") if prop else None,
        "review": rev.model_dump(mode="json") if rev else None, "report": rep.model_dump(mode="json") if rep else None,
        "cost": ledger.as_dict(),
    }, indent=2, ensure_ascii=False)
