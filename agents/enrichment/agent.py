from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from agents.common.injection_scan import scan_telemetry
from agents.common.prompting import build_prompt
from agents.common.runtime import RunContext, parse_tool_json
from schemas.alert import Alert
from schemas.envelope import TelemetryEnvelope
from schemas.investigation import EnrichmentResult, EvidenceRef, InjectionFlag

NAME = "enrichment"
SYSTEM_PROMPT = (Path(__file__).parent / "prompt.md").read_text(encoding="utf-8")


class EnrichmentBundle(BaseModel):
    alert_id: str
    tenant_id: str
    results: list[EnrichmentResult] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    injection_flags: list[InjectionFlag] = Field(default_factory=list)


def indicators(alert: Alert) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for ev in alert.evidences:
        d = ev.data
        p = d.get("process") if isinstance(d.get("process"), dict) else {}
        h = (p.get("hash") or {}).get("sha256") if isinstance(p.get("hash"), dict) else None
        if h:
            out.append(("hash", h))
        dst = d.get("destination") if isinstance(d.get("destination"), dict) else {}
        if dst.get("ip"):
            out.append(("ip", dst["ip"]))
        for cve in d.get("vulnerability", {}).get("ids", []) if isinstance(d.get("vulnerability"), dict) else []:
            out.append(("cve", cve))
    return sorted(set(out))


TOOL_FOR = {"hash": ("mcp__threatintel__lookup_hash", "sha256"), "ip": ("mcp__threatintel__lookup_ip", "ip"), "cve": ("mcp__threatintel__lookup_cve", "cve_id")}


async def run(ctx: RunContext, runner, alert: Alert) -> EnrichmentBundle:
    env = TelemetryEnvelope.wrap(kind="alert", tenant_id=ctx.tenant_id, source="elastic:alert", telemetry=alert.model_dump(mode="json"))
    prompt = build_prompt(task=f"Enrich indicators for alert {alert.alert_id}, tenant {ctx.tenant_id}.", envelopes=[env], output_instructions="Return an EnrichmentBundle JSON object.")

    async def offline_impl() -> EnrichmentBundle:
        # STUB(v0): deterministic enrichment loop over the fixture backend.
        b = EnrichmentBundle(alert_id=alert.alert_id, tenant_id=ctx.tenant_id)
        for kind, value in indicators(alert):
            tool, arg = TOOL_FOR[kind]
            rec = await ctx.broker.call(agent=NAME, tool=tool, args={"tenant_id": ctx.tenant_id, arg: value})
            b.evidence.append(rec.evidence_ref)
            res = parse_tool_json(rec) or {}
            b.injection_flags += scan_telemetry(res, evidence_ref=rec.evidence_ref.ref_id)
            b.results.append(EnrichmentResult(indicator=value, indicator_type=kind, provider=str(res.get("provider", "fixture")),
                                              verdict=res.get("verdict", "unknown"), detail=dict(res.get("detail") or {}), evidence_ref=rec.evidence_ref.ref_id))
        return b

    return await runner.run(ctx=ctx, agent=NAME, system_prompt=SYSTEM_PROMPT, prompt=prompt, output_model=EnrichmentBundle, offline_impl=offline_impl)
