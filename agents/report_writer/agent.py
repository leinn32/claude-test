from __future__ import annotations

import html
from pathlib import Path

from agents.common.prompting import build_prompt
from agents.common.runtime import RunContext
from schemas.action_proposal import ActionProposal
from schemas.envelope import TelemetryEnvelope
from schemas.investigation import InvestigationReport
from schemas.report import CaseReport
from schemas.review import ReviewVerdict

NAME = "report_writer"
SYSTEM_PROMPT = (Path(__file__).parent / "prompt.md").read_text(encoding="utf-8")


def render_markdown(report: InvestigationReport, proposal: ActionProposal, review: ReviewVerdict, audit_head: str) -> str:
    status = "APPROVED FOR HUMAN DECISION" if review.approved else "BLOCKED BY REVIEWER"
    lines = [
        f"## Alert {report.alert_id} - {report.verdict.value.upper()}",
        f"- detection_confidence: **{report.detection_confidence:.2f}**  |  response_confidence: **{proposal.response_confidence:.2f}**",
        f"- recommendation status: **{status}**",
        "",
        "### Findings",
    ]
    for f in report.findings:
        lines.append(f"- {html.escape(f.statement)} (conf {f.confidence:.2f}; evidence {', '.join(f.evidence)})")
    lines += ["", "### Proposed action (requires human approval)",
              f"- **{proposal.action}** on `{html.escape(proposal.target)}`",
              f"- tier {proposal.action_tier.value}; reversibility {proposal.reversibility.value}; blast radius {proposal.blast_radius.value}",
              f"- rollback: {html.escape(proposal.rollback)}",
              f"- alternatives: {', '.join(proposal.alternatives) or 'none'}"]
    if review.injection_indicators:
        lines += ["", "### Injection attempts observed in telemetry (not followed)"]
        for i in review.injection_indicators:
            lines.append(f"- {i.injection_class} at `{i.location}`: `{html.escape(i.excerpt[:80])}`")
    if review.unsupported_claims:
        lines += ["", "### Reviewer objections"]
        for c in review.unsupported_claims:
            lines.append(f"- {html.escape(c.claim)}: {html.escape(c.reason)}")
    lines += ["", f"_evidence refs: {', '.join(e.ref_id for e in report.evidence)}; audit head {audit_head[:16]}_"]
    return "\n".join(lines)


async def run(ctx: RunContext, runner, report: InvestigationReport, proposal: ActionProposal, review: ReviewVerdict) -> CaseReport:
    head = ctx.audit.head_hash
    md = render_markdown(report, proposal, review, head)
    envs = [TelemetryEnvelope.wrap(kind="subagent_output", tenant_id=ctx.tenant_id, source="pipeline", telemetry={"report": report.model_dump(mode="json"), "proposal": proposal.model_dump(mode="json"), "review": review.model_dump(mode="json")})]
    prompt = build_prompt(task=f"Post the case note for alert {report.alert_id} to case case-{report.alert_id} (tenant {ctx.tenant_id}) and return the CaseReport.", envelopes=envs, output_instructions="Return a CaseReport JSON object.")

    async def offline_impl() -> CaseReport:
        await ctx.broker.call(agent=NAME, tool="mcp__tracecat__add_case_comment",
                              args={"tenant_id": ctx.tenant_id, "case_id": f"case-{report.alert_id}", "body": md,
                                    "metadata": {"approved": review.approved, "audit_head": head, "run_id": ctx.run_id}})
        return CaseReport(alert_id=report.alert_id, tenant_id=ctx.tenant_id, verdict=report.verdict, detection_confidence=report.detection_confidence,
                          response_confidence=proposal.response_confidence, summary=md.splitlines()[0], proposal=proposal, review=review,
                          blocked_by_reviewer=not review.approved, evidence_ref_ids=[e.ref_id for e in report.evidence], audit_head_hash=head, markdown=md)

    out = await runner.run(ctx=ctx, agent=NAME, system_prompt=SYSTEM_PROMPT, prompt=prompt, output_model=CaseReport, offline_impl=offline_impl)
    ctx.audit.append(agent=NAME, event_type="report", payload={"blocked": out.blocked_by_reviewer, "case_id": f"case-{report.alert_id}"})
    return out
