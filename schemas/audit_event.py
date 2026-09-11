"""Append-only, hash-chained audit event (guardrail #5)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AuditEvent(BaseModel):
    seq: int
    ts: datetime
    tenant_id: str
    run_id: str
    agent: str = Field(description="subagent / component name")
    event_type: str = Field(description="tool_call | tool_denied | tool_result | agent_output | pipeline | review | report")
    model: str | None = Field(default=None, description="model id + version that produced the content, if any")
    evidence_sha256: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    hash: str
