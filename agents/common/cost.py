"""Per-subagent, per-alert token and USD accounting.

Sources, in order of preference:
1. SDK ``ResultMessage.total_cost_usd`` / ``model_usage`` (client-side estimate per
   code.claude.com/docs/en/agent-sdk/cost-tracking: "not authoritative billing data").
2. Our price table below when only token counts are known.
3. Offline runner: character-based token *estimates*, flagged ``estimated=True``.

Billing note (from the brief, not independently verified here): Agent SDK usage
on subscription plans draws from a separate credit pool since June 2026. We
therefore surface USD per alert as a first-class metric regardless of auth mode.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Anthropic first-party list prices, USD per 1M tokens. Source: claude-api skill
# pricing table cached 2026-06-24 (input/output). Cache multipliers below are
# # UNVERIFIED: (recalled: cache read 0.1x, 5-min cache write 1.25x of input).
PRICE_TABLE: dict[str, dict[str, float]] = {
    "claude-sonnet-5": {"input": 2.00, "output": 10.00},
    "claude-opus-5": {"input": 5.00, "output": 25.00},
    "claude-haiku-4-5": {"input": 1.00, "output": 5.00},
    "claude-fable-5-1": {"input": 10.00, "output": 50.00},
}
CACHE_READ_MULT = 0.1
CACHE_WRITE_MULT = 1.25


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0
    usd: float = 0.0
    estimated: bool = False
    model: str | None = None

    def add(self, other: "Usage") -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_input_tokens += other.cache_read_input_tokens
        self.cache_creation_input_tokens += other.cache_creation_input_tokens
        self.usd += other.usd
        self.estimated = self.estimated or other.estimated
        self.model = self.model or other.model

    def as_dict(self) -> dict[str, Any]:
        return {
            "input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
            "cache_read_input_tokens": self.cache_read_input_tokens,
            "cache_creation_input_tokens": self.cache_creation_input_tokens,
            "usd": round(self.usd, 6), "estimated": self.estimated, "model": self.model,
        }


def price_usage(model: str, u: Usage) -> float:
    p = PRICE_TABLE.get(_normalize(model))
    if p is None:
        return 0.0
    per = 1_000_000
    return (u.input_tokens * p["input"] + u.output_tokens * p["output"]
            + u.cache_read_input_tokens * p["input"] * CACHE_READ_MULT
            + u.cache_creation_input_tokens * p["input"] * CACHE_WRITE_MULT) / per


def _normalize(model: str) -> str:
    # SDK reports full ids; strip date suffixes if present (e.g. claude-sonnet-5-20260501)
    parts = model.split("-")
    if parts and parts[-1].isdigit() and len(parts[-1]) == 8:
        parts = parts[:-1]
    return "-".join(parts)


def estimate_tokens(text: str) -> int:
    # ~4 chars/token is a coarse English/JSON heuristic; only used offline.
    return max(1, len(text) // 4)


@dataclass
class CostLedger:
    alert_id: str
    by_agent: dict[str, Usage] = field(default_factory=dict)

    def record(self, agent: str, usage: Usage) -> None:
        self.by_agent.setdefault(agent, Usage()).add(usage)

    def total(self) -> Usage:
        t = Usage()
        for u in self.by_agent.values():
            t.add(u)
        return t

    def as_dict(self) -> dict[str, Any]:
        return {"alert_id": self.alert_id, "total": self.total().as_dict(), "by_agent": {k: v.as_dict() for k, v in self.by_agent.items()}}
