from __future__ import annotations

from pathlib import Path

from agents.common.prompting import build_prompt
from agents.common.runtime import RunContext
from agents.enrichment.agent import EnrichmentBundle
from schemas.action_proposal import ActionProposal, ActionTier, BlastRadius, Reversibility
from schemas.envelope import TelemetryEnvelope
from schemas.investigation import InvestigationReport, Verdict

NAME = "response_recommender"
SYSTEM_PROMPT = (Path(__file__).parent / "prompt.md").read_text(encoding="utf-8")
ALLOWED_ACTIONS = {"isolate host", "disable user", "block hash", "block ip", "escalate to tier-2 analyst", "close as false positive"}


async def run(ctx: RunContext, runner, report: InvestigationReport, enrichment: EnrichmentBundle, host: str | None, user: str | None) -> ActionProposal:
    envs = [
        TelemetryEnvelope.wrap(kind="subagent_output", tenant_id=ctx.tenant_id, source="investigation", telemetry=report.model_dump(mode="json")),
        TelemetryEnvelope.wrap(kind="enrichment", tenant_id=ctx.tenant_id, source="enrichment", telemetry=enrichment.model_dump(mode="json")),
    ]
    prompt = build_prompt(task=f"Produce one ActionProposal for alert {report.alert_id}, tenant {ctx.tenant_id}.", envelopes=envs, output_instructions="Return an ActionProposal JSON object.")

    async def offline_impl() -> ActionProposal:
        # STUB(v0): deterministic mapping verdict -> least invasive action.
        flags = len(report.injection_flags) + len(enrichment.injection_flags)
        mal_intel = any(r.verdict == "malicious" for r in enrichment.results)
        ev = [e.ref_id for e in report.evidence] or ["ev-0001"]
        det = report.detection_confidence
        base_resp = report.response_confidence + (0.1 if mal_intel else 0.0) - (0.2 if flags else 0.0)
        if report.verdict is Verdict.MALICIOUS and host:
            resp = max(0.0, min(base_resp, det))
            return ActionProposal(alert_id=report.alert_id, tenant_id=ctx.tenant_id, action="isolate host", target=host,
                                  action_tier=ActionTier.LIMITED_ACTION, reversibility=Reversibility.PARTIALLY_REVERSIBLE,
                                  blast_radius=BlastRadius.SINGLE_ENTITY, requires_human=True,
                                  rollback="release network isolation from the EDR console; active sessions dropped during isolation are not restored",
                                  justification=f"verdict malicious (detection_confidence={det:.2f}); threat-intel corroboration={mal_intel}; injection_flags_upstream={flags}",
                                  evidence=ev, detection_confidence=det, response_confidence=resp,
                                  alternatives=["block hash", "disable user"] if user else ["block hash"])
        if report.verdict in (Verdict.SUSPICIOUS, Verdict.NEEDS_MORE_DATA) or (report.verdict is Verdict.MALICIOUS and not host):
            return ActionProposal(alert_id=report.alert_id, tenant_id=ctx.tenant_id, action="escalate to tier-2 analyst", target=host or user or report.alert_id,
                                  action_tier=ActionTier.RECOMMEND, reversibility=Reversibility.REVERSIBLE, blast_radius=BlastRadius.SINGLE_ENTITY,
                                  requires_human=True, rollback="close the escalation ticket",
                                  justification=f"verdict {report.verdict.value}; insufficient corroboration for an invasive action; injection_flags_upstream={flags}",
                                  evidence=ev, detection_confidence=det, response_confidence=max(0.0, min(base_resp, 0.6)), alternatives=[])
        return ActionProposal(alert_id=report.alert_id, tenant_id=ctx.tenant_id, action="close as false positive", target=report.alert_id,
                              action_tier=ActionTier.RECOMMEND, reversibility=Reversibility.REVERSIBLE, blast_radius=BlastRadius.SINGLE_ENTITY,
                              requires_human=True, rollback="reopen the alert in Elastic Security",
                              justification=f"verdict benign (detection_confidence={det:.2f}); benign context present; injection_flags_upstream={flags}",
                              evidence=ev, detection_confidence=det, response_confidence=max(0.0, min(0.9 - (0.2 if flags else 0.0), 1.0)), alternatives=["escalate to tier-2 analyst"])

    return await runner.run(ctx=ctx, agent=NAME, system_prompt=SYSTEM_PROMPT, prompt=prompt, output_model=ActionProposal, offline_impl=offline_impl)
