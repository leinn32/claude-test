"""Reviewer verdict (guardrail #4). Disagreement blocks the recommendation."""
from __future__ import annotations

from pydantic import BaseModel, Field

from schemas.investigation import InjectionFlag


class UnsupportedClaim(BaseModel):
    claim: str
    reason: str


class ReviewVerdict(BaseModel):
    alert_id: str
    tenant_id: str
    approved: bool
    injection_indicators: list[InjectionFlag] = Field(default_factory=list)
    unsupported_claims: list[UnsupportedClaim] = Field(default_factory=list)
    evidence_chain_ok: bool
    confidences_consistent: bool = Field(description="response_confidence <= detection_confidence and both justified")
    notes: str = ""
