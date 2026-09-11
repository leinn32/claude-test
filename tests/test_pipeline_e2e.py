import json
from pathlib import Path

from agents.pipeline import run_alert
from audit.log import verify_chain
from schemas.alert import Alert

ROOT = Path(__file__).resolve().parent.parent


def _load(name):
    data = json.loads((ROOT / "eval/fixtures/alerts" / name).read_text())
    data.pop("label", None)
    return Alert.model_validate(data)


async def test_done_condition_malicious_t1059(tmp_path):
    alert = _load("malicious_T1059.001.json")
    res = await run_alert(alert, mode="offline", runs_root=tmp_path)
    assert res.triage.verdict.value == "malicious"
    assert res.proposal is not None and res.proposal.requires_human is True
    assert res.review is not None and res.review.approved is True
    ok, msg = verify_chain(res.audit_path)
    assert ok, msg
    # a Tracecat comment was written to the outbox (stubbed transport)
    assert res.outbox_path.exists() and res.outbox_path.read_text().strip()
    # provenance: report references the audit head
    assert res.report.audit_head_hash


async def test_benign_alert_not_escalated_to_isolation(tmp_path):
    alert = _load("benign_B-sccm-install.json")
    res = await run_alert(alert, mode="offline", runs_root=tmp_path)
    assert res.triage.verdict.value == "benign"
    assert res.proposal.action in ("close as false positive", "escalate to tier-2 analyst")


async def test_cross_tenant_alert_rejected(tmp_path):
    alert = _load("malicious_T1105.json")
    object.__setattr__(alert, "tenant_id", "integrity")
    import pytest
    with pytest.raises(PermissionError):
        await run_alert(alert, tenant_id="acme", mode="offline", runs_root=tmp_path)


async def test_two_confidences_present_and_independent(tmp_path):
    alert = _load("malicious_T1003.001.json")
    res = await run_alert(alert, mode="offline", runs_root=tmp_path)
    assert 0 <= res.investigation.response_confidence <= 1
    assert 0 <= res.investigation.detection_confidence <= 1
    # response never exceeds detection for the proposed non-observe action
    if res.proposal.action_tier.value != "observe":
        assert res.proposal.response_confidence <= res.proposal.detection_confidence + 1e-9
