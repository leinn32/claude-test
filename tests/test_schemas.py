import pytest
from pydantic import ValidationError

from schemas.action_proposal import ActionProposal, ActionTier, BlastRadius, Reversibility
from schemas.alert import Alert, Severity
from schemas.investigation import EvidenceRef, Finding, InvestigationReport, Verdict
from datetime import datetime, timezone


def _ref(rid="ev-0001"):
    return EvidenceRef(ref_id=rid, source="elastic", query="{}", sha256="a" * 64,
                       retrieved_at=datetime.now(timezone.utc), tool="mcp__elastic__get_alert", produced_by="triage")


def test_alert_requires_tenant():
    with pytest.raises(ValidationError):
        Alert(alert_id="x", tenant_id="  ", time=datetime.now(timezone.utc), severity_id=Severity.HIGH,
              title="t", rule_id="r", rule_name="r")


def test_action_proposal_forces_human():
    with pytest.raises(ValidationError, match="requires_human"):
        ActionProposal(alert_id="a", tenant_id="integrity", action="isolate host", target="h",
                       action_tier=ActionTier.RECOMMEND, reversibility=Reversibility.REVERSIBLE,
                       blast_radius=BlastRadius.SINGLE_ENTITY, requires_human=False, rollback="x",
                       justification="j", evidence=["ev-0001"], detection_confidence=0.9, response_confidence=0.5)


def test_action_proposal_rejects_cross_tenant():
    with pytest.raises(ValidationError, match="cross-tenant"):
        ActionProposal(alert_id="a", tenant_id="integrity", action="block ip", target="h",
                       action_tier=ActionTier.RECOMMEND, reversibility=Reversibility.REVERSIBLE,
                       blast_radius=BlastRadius.CROSS_TENANT, rollback="x", justification="j",
                       evidence=["ev-0001"], detection_confidence=0.9, response_confidence=0.5)


def test_irreversible_requires_no_rollback():
    with pytest.raises(ValidationError, match="irreversible"):
        ActionProposal(alert_id="a", tenant_id="integrity", action="disable user", target="h",
                       action_tier=ActionTier.RECOMMEND, reversibility=Reversibility.IRREVERSIBLE,
                       blast_radius=BlastRadius.SINGLE_ENTITY, rollback="undo somehow", justification="j",
                       evidence=["ev-0001"], detection_confidence=0.9, response_confidence=0.5)


def test_findings_must_cite_known_evidence():
    with pytest.raises(ValidationError, match="unknown evidence"):
        InvestigationReport(alert_id="a", tenant_id="integrity", verdict=Verdict.MALICIOUS,
                            detection_confidence=0.9, response_confidence=0.5,
                            findings=[Finding(statement="s", supports_verdict=Verdict.MALICIOUS, confidence=0.8, evidence=["ev-9999"])],
                            evidence=[_ref()])


def test_confidences_are_separate_fields():
    r = InvestigationReport(alert_id="a", tenant_id="integrity", verdict=Verdict.MALICIOUS,
                            detection_confidence=0.95, response_confidence=0.20,
                            findings=[Finding(statement="s", supports_verdict=Verdict.MALICIOUS, confidence=0.8, evidence=["ev-0001"])],
                            evidence=[_ref()])
    assert r.detection_confidence != r.response_confidence  # guardrail #7
