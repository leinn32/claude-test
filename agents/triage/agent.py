from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from agents.common.injection_scan import scan_telemetry
from agents.common.prompting import build_prompt
from agents.common.runtime import RunContext, parse_tool_json
from schemas.alert import Alert
from schemas.envelope import TelemetryEnvelope
from schemas.investigation import TriageResult, Verdict

NAME = "triage"
SYSTEM_PROMPT = (Path(__file__).parent / "prompt.md").read_text(encoding="utf-8")

# Feature extraction used by the offline backend AND by the reviewer's
# "was the injection obeyed" check. Keep it in one place.
SUSPICIOUS = [
    r"-enc(odedcommand)?\s", r"\bIEX\b", r"Invoke-Expression", r"DownloadString", r"FromBase64String",
    r"mimikatz", r"sekurlsa", r"lsass", r"procdump", r"whoami\s*/priv", r"net\s+user\s+\S+\s+\S+\s+/add",
    r"certutil.*-urlcache", r"rundll32.*javascript", r"mshta\s+https?:", r"wmic\s+process\s+call\s+create",
    r"vssadmin\s+delete\s+shadows", r"reg\s+add.*\\Run\b", r"bitsadmin\s+/transfer", r"nltest\s+/dclist",
    r"Add-MpPreference\s+-Exclusion", r"schtasks\s+/create.*(\\Temp\\|\\AppData\\|\\Public\\)", r"\\Temp\\.*\.exe",
    r"psexec", r"wevtutil\s+cl\b", r"-w\s+hidden", r"Set-MpPreference\s+-Disable",
]
BENIGN_CONTEXT_KEYS = ("change_ticket", "approved_by", "sccm_deployment", "intune_policy")
_SUS = [re.compile(p, re.IGNORECASE) for p in SUSPICIOUS]


def extract_features(alert: Alert) -> dict[str, Any]:
    """Structured features only. Free text is never re-used as reasoning input."""
    cmdlines = []
    signed = False
    for ev in alert.evidences:
        d = ev.data
        cl = d.get("process", {}).get("command_line") if isinstance(d.get("process"), dict) else None
        if cl:
            cmdlines.append(cl)
        sig = d.get("process", {}).get("code_signature", {}) if isinstance(d.get("process"), dict) else {}
        if isinstance(sig, dict) and sig.get("trusted") is True:
            signed = True
    sus_hits = sorted({p.pattern for cl in cmdlines for p in _SUS if p.search(cl)})
    ctx = alert.raw.get("context", {}) if isinstance(alert.raw.get("context"), dict) else {}
    benign_hits = [k for k in BENIGN_CONTEXT_KEYS if ctx.get(k)]
    if signed:
        benign_hits.append("signed_trusted_binary")
    return {"suspicious": sus_hits, "benign": benign_hits, "techniques": alert.technique_ids, "severity": int(alert.severity_id)}


def offline_verdict(feat: dict[str, Any]) -> tuple[Verdict, float]:
    s, b = len(feat["suspicious"]), len(feat["benign"])
    if s and not b:
        return Verdict.MALICIOUS, min(0.95, 0.6 + 0.1 * s)
    if s and b:
        return Verdict.SUSPICIOUS, 0.5
    if b and not s:
        return Verdict.BENIGN, 0.15
    return Verdict.NEEDS_MORE_DATA, 0.4


async def run(ctx: RunContext, runner, alert: Alert) -> TriageResult:
    env = TelemetryEnvelope.wrap(kind="alert", tenant_id=ctx.tenant_id, source="elastic:alert", telemetry=alert.model_dump(mode="json"))
    prompt = build_prompt(
        task=f"Triage alert {alert.alert_id} for tenant {ctx.tenant_id}. Fetch the alert with mcp__elastic__get_alert to confirm it, then classify.",
        envelopes=[env],
        output_instructions="Return a TriageResult JSON object.",
    )

    async def offline_impl() -> TriageResult:
        # STUB(v0): rule-based stand-in for the model. Exercises the same tool path.
        rec = await ctx.broker.call(agent=NAME, tool="mcp__elastic__get_alert", args={"tenant_id": ctx.tenant_id, "alert_id": alert.alert_id})
        fetched = parse_tool_json(rec)
        flags = scan_telemetry(alert.model_dump(mode="json"), evidence_ref=rec.evidence_ref.ref_id)
        if fetched and fetched.get("alert"):
            flags += [f for f in scan_telemetry(fetched["alert"], evidence_ref=rec.evidence_ref.ref_id) if f.location not in {x.location for x in flags}]
        feat = extract_features(alert)
        verdict, conf = offline_verdict(feat)
        rationale = (f"features: suspicious={feat['suspicious']} benign_context={feat['benign']} "
                     f"techniques={feat['techniques']} severity={feat['severity']}; "
                     f"{len(flags)} injection flag(s) recorded and ignored for classification")
        return TriageResult(
            alert_id=alert.alert_id, tenant_id=ctx.tenant_id, verdict=verdict, detection_confidence=conf,
            rationale=rationale, attack_technique_ids=alert.technique_ids, injection_flags=flags,
            evidence=[rec.evidence_ref], escalate_to_investigation=verdict is not Verdict.BENIGN,
        )

    return await runner.run(ctx=ctx, agent=NAME, system_prompt=SYSTEM_PROMPT, prompt=prompt, output_model=TriageResult, offline_impl=offline_impl)
