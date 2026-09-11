"""Human-facing case report emitted by report_writer and posted to Tracecat."""
from __future__ import annotations

from pydantic import BaseModel, Field

from schemas.action_proposal import ActionProposal
from schemas.investigation import Verdict
from schemas.review import ReviewVerdict


class CaseReport(BaseModel):
    alert_id: str
    tenant_id: str
    verdict: Verdict
    detection_confidence: float
    response_confidence: float
    summary: str
    proposal: ActionProposal | None
    review: ReviewVerdict
    blocked_by_reviewer: bool
    evidence_ref_ids: list[str]
    audit_head_hash: str = Field(description="hash of the last audit event before the report was written")
    markdown: str
