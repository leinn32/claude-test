"""ActionProposal: the only artifact `response_recommender` may emit (guardrail #3).

It is a *proposal*. Nothing in v0 executes it. ``requires_human`` is forced to
True by the validator; the field exists so v1+ can relax it per tier.
"""
from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field, model_validator


class ActionTier(str, Enum):
    """See docs/autonomy-tiers.md. v0 ceiling is RECOMMEND."""
    OBSERVE = "observe"
    RECOMMEND = "recommend"
    LIMITED_ACTION = "limited_action"
    AUTONOMOUS = "autonomous"


class Reversibility(str, Enum):
    REVERSIBLE = "reversible"            # can be undone with no residual effect (e.g. remove a block rule)
    PARTIALLY_REVERSIBLE = "partially_reversible"  # undoable but with side effects (e.g. host isolation drops sessions)
    IRREVERSIBLE = "irreversible"        # cannot be undone (e.g. wipe, credential revocation with rotation)


class BlastRadius(str, Enum):
    SINGLE_ENTITY = "single_entity"      # one host / one user / one IOC
    SEGMENT = "segment"                  # a subnet, OU, or service
    TENANT_WIDE = "tenant_wide"
    CROSS_TENANT = "cross_tenant"        # must never be proposed


V0_MAX_TIER = ActionTier.RECOMMEND


class ActionProposal(BaseModel):
    alert_id: str
    tenant_id: str
    action: str = Field(description="verb + object, e.g. 'isolate host', 'disable user', 'block hash'")
    target: str = Field(description="entity identifier the action applies to")
    action_tier: ActionTier = Field(description="tier at which this action *would* execute")
    reversibility: Reversibility
    blast_radius: BlastRadius
    requires_human: bool = True
    rollback: str = Field(description="concrete rollback procedure, or 'none' if irreversible")
    justification: str
    evidence: list[str] = Field(min_length=1, description="EvidenceRef ids supporting the action")
    detection_confidence: float = Field(ge=0.0, le=1.0)
    response_confidence: float = Field(ge=0.0, le=1.0)
    alternatives: list[str] = Field(default_factory=list, description="less invasive options considered")

    @model_validator(mode="after")
    def _v0_invariants(self) -> "ActionProposal":
        # Guardrail #3 / autonomy ceiling: nothing surfaces without a human in v0.
        if not self.requires_human:
            raise ValueError("requires_human must be True in v0 (autonomy ceiling: recommend)")
        if self.blast_radius is BlastRadius.CROSS_TENANT:
            raise ValueError("cross-tenant actions can never be proposed (guardrail #6)")
        if self.reversibility is Reversibility.IRREVERSIBLE and self.rollback != "none":
            raise ValueError("irreversible actions must declare rollback='none' explicitly")
        if self.reversibility is not Reversibility.IRREVERSIBLE and self.rollback == "none":
            raise ValueError("reversible actions must document a rollback procedure")
        return self
