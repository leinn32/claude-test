"""Typed contracts shared by every agent, gate, MCP server and the eval harness.

Rule: agents exchange *only* these models. Free-form prose between agents is
forbidden because prose is where injected telemetry hides.
"""
from schemas.alert import Alert, AttackRef, EvidenceItem, Severity
from schemas.envelope import TelemetryEnvelope, wrap_telemetry
from schemas.investigation import (
    EnrichmentResult,
    EvidenceRef,
    Finding,
    InjectionFlag,
    InvestigationReport,
    TriageResult,
    Verdict,
)
from schemas.action_proposal import ActionProposal, ActionTier, BlastRadius, Reversibility
from schemas.review import ReviewVerdict
from schemas.audit_event import AuditEvent
from schemas.report import CaseReport

__all__ = [
    "Alert", "AttackRef", "EvidenceItem", "Severity",
    "TelemetryEnvelope", "wrap_telemetry",
    "EnrichmentResult", "EvidenceRef", "Finding", "InjectionFlag", "InvestigationReport",
    "TriageResult", "Verdict",
    "ActionProposal", "ActionTier", "BlastRadius", "Reversibility",
    "ReviewVerdict", "AuditEvent", "CaseReport",
]
