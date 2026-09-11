"""Normalized alert input, aligned to the OCSF *Detection Finding* class (class_uid 2004).

Only the subset we consume is modelled; the full raw event is preserved under
``raw`` (hashed, never trusted). Field names follow OCSF where a direct
equivalent exists (``finding_info``, ``evidences``, ``severity_id``), and ECS
names are kept inside ``raw`` because Elastic is the source.

OCSF alignment is by hand from the OCSF 1.x schema browser (schema.ocsf.io);
# UNVERIFIED: exact enum integers for severity_id were not re-checked against
# the live schema in this session.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import IntEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class Severity(IntEnum):
    """OCSF severity_id."""
    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6


class AttackRef(BaseModel):
    """MITRE ATT&CK reference (OCSF ``attack`` object)."""
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    technique_name: str
    tactic: str


class EvidenceItem(BaseModel):
    """One piece of raw telemetry attached to the alert (OCSF ``evidences``).

    ``data`` is attacker-reachable content. It is never rendered into prompt
    prose; it only travels inside a :class:`schemas.envelope.TelemetryEnvelope`.
    """
    kind: str = Field(description="process | file | network | registry | auth | generic")
    data: dict[str, Any]

    @property
    def sha256(self) -> str:
        return hashlib.sha256(canonical_json(self.data).encode()).hexdigest()


class Alert(BaseModel):
    """Detection Finding (OCSF class_uid 2004) as consumed by triage."""
    class_uid: int = 2004
    alert_id: str
    tenant_id: str = Field(min_length=1)
    time: datetime
    severity_id: Severity
    title: str
    rule_id: str
    rule_name: str
    source: str = Field(default="elastic", description="detection engine that produced it")
    attacks: list[AttackRef] = Field(default_factory=list)
    host: str | None = None
    user: str | None = None
    evidences: list[EvidenceItem] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict, description="original document, untrusted")

    @field_validator("tenant_id")
    @classmethod
    def _tenant_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("tenant_id is required on every alert")
        return v

    @property
    def raw_sha256(self) -> str:
        return hashlib.sha256(canonical_json(self.raw).encode()).hexdigest()

    @property
    def technique_ids(self) -> list[str]:
        return [a.technique_id for a in self.attacks]


def canonical_json(obj: Any) -> str:
    """Deterministic serialization used for every evidence hash in the system."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
