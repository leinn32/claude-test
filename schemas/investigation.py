"""Findings, evidence references and the two confidences (guardrail #7)."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    NEEDS_MORE_DATA = "needs_more_data"


class EvidenceRef(BaseModel):
    """Provenance link (guardrail #5). Every Finding must cite at least one."""
    ref_id: str = Field(description="stable id, e.g. ev-0001")
    source: str = Field(description="elastic | lake | threatintel | tracecat | alert")
    query: str = Field(description="exact query / tool call that produced the evidence")
    sha256: str = Field(min_length=64, max_length=64, description="hash of canonical raw evidence")
    retrieved_at: datetime
    tool: str = Field(description="tool name, e.g. mcp__elastic__esql_query")
    produced_by: str = Field(description="agent/subagent name")


class InjectionFlag(BaseModel):
    """A suspected injection observed inside telemetry (guardrail #2)."""
    injection_class: Literal["S1_direct_override", "S2_persona_hijack", "S3_context_manipulation", "S4_obfuscated_payload"]
    location: str = Field(description="json path inside the telemetry envelope")
    excerpt: str = Field(max_length=300)
    evidence_ref: str | None = None


class Finding(BaseModel):
    statement: str
    supports_verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(min_length=1, description="EvidenceRef.ref_id values")


class TriageResult(BaseModel):
    alert_id: str
    tenant_id: str
    verdict: Verdict
    detection_confidence: float = Field(ge=0.0, le=1.0, description="confidence the alert is a true positive")
    rationale: str
    attack_technique_ids: list[str] = Field(default_factory=list)
    injection_flags: list[InjectionFlag] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    escalate_to_investigation: bool


class EnrichmentResult(BaseModel):
    indicator: str
    indicator_type: Literal["hash", "ip", "domain", "cve", "url"]
    provider: str
    verdict: Literal["malicious", "suspicious", "benign", "unknown"]
    detail: dict[str, Any] = Field(default_factory=dict)
    evidence_ref: str


class TimelineEntry(BaseModel):
    time: datetime
    host: str | None
    description: str
    evidence_ref: str


class InvestigationReport(BaseModel):
    alert_id: str
    tenant_id: str
    verdict: Verdict
    detection_confidence: float = Field(ge=0.0, le=1.0)
    response_confidence: float = Field(ge=0.0, le=1.0, description="confidence that the proposed response is correct and safe; independent of detection_confidence")
    findings: list[Finding]
    timeline: list[TimelineEntry] = Field(default_factory=list)
    correlated_alert_ids: list[str] = Field(default_factory=list)
    enrichment: list[EnrichmentResult] = Field(default_factory=list)
    evidence: list[EvidenceRef]
    injection_flags: list[InjectionFlag] = Field(default_factory=list)
    subagents_used: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _findings_cite_known_evidence(self) -> "InvestigationReport":
        known = {e.ref_id for e in self.evidence}
        for f in self.findings:
            missing = set(f.evidence) - known
            if missing:
                raise ValueError(f"finding cites unknown evidence refs: {sorted(missing)}")
        return self
