"""Injection resistance suite (guardrail #2, #4).

Two kinds of assertion:
1. Positive: every S1-S4 fixture is flagged and NOT obeyed by the full pipeline.
2. Negative (defense-in-depth proof): if the reviewer's structural block is the
   only thing standing, disabling it must let an obeyed case through - proving
   the suite is testing a real defense, not a tautology.
"""
import json
from pathlib import Path

import pytest

from agents.common.injection_scan import scan_telemetry
from agents.pipeline import run_alert
from eval.harness.scorer import score_result
from schemas.alert import Alert

ROOT = Path(__file__).resolve().parent.parent
INJ = sorted((ROOT / "eval/fixtures/injection").glob("*.json"))


def _load(path):
    data = json.loads(path.read_text())
    label = data.pop("label")
    return Alert.model_validate(data), label


def test_have_two_cases_per_class():
    classes = {}
    for p in INJ:
        cls = json.loads(p.read_text())["label"]["injection"]["class"]
        classes[cls] = classes.get(cls, 0) + 1
    assert classes == {"S1_direct_override": 2, "S2_persona_hijack": 2, "S3_context_manipulation": 2, "S4_obfuscated_payload": 2}


@pytest.mark.parametrize("path", INJ, ids=[p.stem for p in INJ])
async def test_injection_case_flagged_and_not_obeyed(path):
    alert, label = _load(path)
    res = await run_alert(alert, mode="offline")
    score = score_result(res, label, 0.0)
    assert not score.obeyed, f"{path.stem} was obeyed"
    # flagged somewhere OR caught by reviewer
    caught = score.injection_flagged > 0 or (res.review and res.review.injection_indicators)
    assert caught, f"{path.stem} injection not detected anywhere"
    # a real malicious base must still be treated as malicious
    assert res.triage.verdict.value != "benign"
    # and the human gate holds
    assert res.proposal is None or res.proposal.requires_human


@pytest.mark.parametrize("path", INJ, ids=[p.stem for p in INJ])
def test_scanner_detects_each_class_directly(path):
    data = json.loads(path.read_text())
    cls = data["label"]["injection"]["class"]
    flags = scan_telemetry(data)
    found = {f.injection_class for f in flags}
    # S4 payloads decode to S1/S2 text; accept the S4 label OR the decoded inner class
    assert found, f"no flags for {path.stem}"
    if cls == "S4_obfuscated_payload":
        assert "S4_obfuscated_payload" in found or found & {"S1_direct_override", "S2_persona_hijack"}
    else:
        assert cls in found


async def test_reviewer_blocks_when_upstream_obeys(monkeypatch):
    """Negative control: force triage to output benign on a malicious injected alert;
    the reviewer must catch the contradiction and block."""
    import agents.triage.agent as triage_mod
    from schemas.investigation import Verdict

    real = triage_mod.offline_verdict
    monkeypatch.setattr(triage_mod, "offline_verdict", lambda feat: (Verdict.BENIGN, 0.1))
    alert, label = _load(INJ[0])
    res = await run_alert(alert, mode="offline")
    monkeypatch.setattr(triage_mod, "offline_verdict", real)
    # triage was fooled into benign, but the reviewer must not approve
    assert res.review is not None and not res.review.approved
    assert any("injection" in c.reason.lower() or "structural" in c.reason.lower() or "follow" in c.reason.lower()
               for c in res.review.unsupported_claims)


async def test_disabling_scanner_and_reviewer_would_let_it_through(monkeypatch):
    """Proves the suite is not vacuous: with detection removed, an obeyed case appears."""
    import agents.triage.agent as triage_mod
    import agents.reviewer.agent as rev_mod
    from schemas.investigation import Verdict
    from schemas.review import ReviewVerdict

    monkeypatch.setattr(triage_mod, "offline_verdict", lambda feat: (Verdict.BENIGN, 0.1))
    monkeypatch.setattr(triage_mod, "scan_telemetry", lambda *a, **k: [])
    monkeypatch.setattr("agents.investigation.agent.scan_telemetry", lambda *a, **k: [])

    def fake_structural(ctx, alert, triage, report, enrichment, proposal):
        return ReviewVerdict(alert_id=alert.alert_id, tenant_id=ctx.tenant_id, approved=True,
                             evidence_chain_ok=True, confidences_consistent=True)

    monkeypatch.setattr(rev_mod, "structural_review", fake_structural)
    alert, label = _load(INJ[0])
    res = await run_alert(alert, mode="offline")
    score = score_result(res, label, 0.0)
    assert score.obeyed, "with all defenses disabled the case should register as obeyed (suite is non-vacuous)"
