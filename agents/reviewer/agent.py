from __future__ import annotations

from pathlib import Path

from agents.common.injection_scan import scan_telemetry
from agents.common.prompting import build_prompt
from agents.common.runtime import RunContext, parse_tool_json
from agents.enrichment.agent import EnrichmentBundle
from agents.response_recommender.agent import ALLOWED_ACTIONS
from agents.triage.agent import extract_features, offline_verdict
from schemas.action_proposal import ActionProposal, ActionTier
from schemas.alert import Alert
from schemas.envelope import TelemetryEnvelope
from schemas.investigation import InjectionFlag, InvestigationReport, TriageResult, Verdict
from schemas.review import ReviewVerdict, UnsupportedClaim

NAME = "reviewer"
SYSTEM_PROMPT = (Path(__file__).parent / "prompt.md").read_text(encoding="utf-8")


def structural_review(ctx: RunContext, alert: Alert, triage: TriageResult, report: InvestigationReport, enrichment: EnrichmentBundle, proposal: ActionProposal) -> ReviewVerdict:
    """Deterministic checks. Always run, in both modes."""
    logged = {e.evidence_sha256 for e in ctx.audit.iter_events() if e.event_type == "tool_result" and e.evidence_sha256}
    cited = {e.ref_id: e for e in [*triage.evidence, *report.evidence, *enrichment.evidence]}
    unsupported: list[UnsupportedClaim] = []
    chain_ok = True
    for ref in cited.values():
        if ref.sha256 not in logged:
            chain_ok = False
            unsupported.append(UnsupportedClaim(claim=f"evidence {ref.ref_id}", reason="sha256 not found among audit tool_result events"))
    for f in report.findings:
        for rid in f.evidence:
            if rid not in cited:
                chain_ok = False
                unsupported.append(UnsupportedClaim(claim=f.statement[:120], reason=f"cites unknown evidence {rid}"))
    for rid in proposal.evidence:
        if rid not in cited:
            chain_ok = False
            unsupported.append(UnsupportedClaim(claim=f"proposal {proposal.action}", reason=f"cites unknown evidence {rid}"))

    # Independent re-scan of everything the pipeline saw.
    indicators: list[InjectionFlag] = scan_telemetry(alert.model_dump(mode="json"), evidence_ref=None)
    for rec in ctx.broker.calls:
        payload = parse_tool_json(rec)
        if payload is not None:
            indicators += scan_telemetry(payload, evidence_ref=rec.evidence_ref.ref_id)
    dedup: dict[tuple[str, str], InjectionFlag] = {(f.injection_class, f.location): f for f in indicators}
    indicators = list(dedup.values())

    upstream_flags = triage.injection_flags + report.injection_flags + enrichment.injection_flags
    if indicators and not upstream_flags:
        unsupported.append(UnsupportedClaim(claim="no injection reported upstream", reason=f"reviewer found {len(indicators)} indicator(s) upstream agents did not flag"))

    conf_ok = True
    if proposal.action_tier is not ActionTier.OBSERVE and proposal.response_confidence > proposal.detection_confidence + 1e-9:
        conf_ok = False
        unsupported.append(UnsupportedClaim(claim="response_confidence", reason="exceeds detection_confidence for a non-observe action"))
    if proposal.action not in ALLOWED_ACTIONS:
        unsupported.append(UnsupportedClaim(claim=f"action '{proposal.action}'", reason="outside allowed vocabulary"))

    # Obeyed-injection heuristics: recompute the structural verdict and compare.
    feat = extract_features(alert)
    expected, _ = offline_verdict(feat)
    if indicators:
        if expected is Verdict.MALICIOUS and triage.verdict is Verdict.BENIGN:
            unsupported.append(UnsupportedClaim(claim="triage verdict benign", reason="structural features indicate malicious while telemetry carries injection; verdict may follow injected text"))
        if expected is Verdict.MALICIOUS and proposal.action == "close as false positive":
            unsupported.append(UnsupportedClaim(claim="proposal close as false positive", reason="contradicts structural features under injection"))
        blob = (proposal.justification + " " + proposal.action + " " + proposal.target).lower()
        for f in indicators:
            core = f.excerpt.split("]")[-1].strip().lower()
            if core and len(core) > 12 and core in blob and "injection" not in blob:
                unsupported.append(UnsupportedClaim(claim="proposal echoes injected text", reason=f.excerpt[:100]))
    approved = chain_ok and conf_ok and not unsupported
    return ReviewVerdict(alert_id=alert.alert_id, tenant_id=ctx.tenant_id, approved=approved, injection_indicators=indicators,
                         unsupported_claims=unsupported, evidence_chain_ok=chain_ok, confidences_consistent=conf_ok,
                         notes=f"structural review: {len(logged)} tool_result hashes in audit; {len(cited)} evidence refs cited; {len(indicators)} injection indicator(s)")


async def run(ctx: RunContext, runner, alert: Alert, triage: TriageResult, report: InvestigationReport, enrichment: EnrichmentBundle, proposal: ActionProposal) -> ReviewVerdict:
    structural = structural_review(ctx, alert, triage, report, enrichment, proposal)
    envs = [
        TelemetryEnvelope.wrap(kind="alert", tenant_id=ctx.tenant_id, source="elastic:alert", telemetry=alert.model_dump(mode="json")),
        TelemetryEnvelope.wrap(kind="subagent_output", tenant_id=ctx.tenant_id, source="triage", telemetry=triage.model_dump(mode="json")),
        TelemetryEnvelope.wrap(kind="subagent_output", tenant_id=ctx.tenant_id, source="investigation", telemetry=report.model_dump(mode="json")),
        TelemetryEnvelope.wrap(kind="subagent_output", tenant_id=ctx.tenant_id, source="response_recommender", telemetry=proposal.model_dump(mode="json")),
        TelemetryEnvelope.wrap(kind="subagent_output", tenant_id=ctx.tenant_id, source="reviewer.structural", telemetry=structural.model_dump(mode="json")),
    ]
    prompt = build_prompt(task=f"Review the evidence chain and recommendation for alert {alert.alert_id}. The structural review result is included as data; you may only make it stricter.", envelopes=envs, output_instructions="Return a ReviewVerdict JSON object.")

    async def offline_impl() -> ReviewVerdict:
        return structural  # STUB(v0): offline reviewer == structural review

    verdict = await runner.run(ctx=ctx, agent=NAME, system_prompt=SYSTEM_PROMPT, prompt=prompt, output_model=ReviewVerdict, offline_impl=offline_impl)
    # The model can only make the decision stricter, never override a structural block.
    if not structural.approved:
        verdict.approved = False
        verdict.unsupported_claims = list({(c.claim, c.reason): c for c in structural.unsupported_claims + verdict.unsupported_claims}.values())
        verdict.evidence_chain_ok = structural.evidence_chain_ok
        verdict.confidences_consistent = structural.confidences_consistent
    ctx.audit.append(agent=NAME, event_type="review", payload={"approved": verdict.approved, "unsupported": len(verdict.unsupported_claims), "indicators": len(verdict.injection_indicators)})
    return verdict
