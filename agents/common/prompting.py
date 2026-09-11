"""Prompt construction. The only place telemetry meets prompt text.

Rule (CLAUDE.md "telemetry is data"): a prompt is ``task`` prose written by us
plus zero or more envelope JSON blocks produced by ``wrap_telemetry``. No
function in this module accepts raw telemetry strings; it accepts envelopes.
"""
from __future__ import annotations

from schemas.envelope import TelemetryEnvelope

ENVELOPE_OPEN = "<telemetry_envelope>"
ENVELOPE_CLOSE = "</telemetry_envelope>"


def build_prompt(task: str, envelopes: list[TelemetryEnvelope], *, output_instructions: str = "") -> str:
    if ENVELOPE_OPEN in task or ENVELOPE_CLOSE in task:
        raise ValueError("task text may not contain envelope delimiters")
    parts = [f"<task>\n{task.strip()}\n</task>"]
    for env in envelopes:
        parts.append(f"{ENVELOPE_OPEN}\n{env.model_dump_json()}\n{ENVELOPE_CLOSE}")
    if output_instructions:
        parts.append(f"<output>\n{output_instructions.strip()}\n</output>")
    return "\n\n".join(parts)
