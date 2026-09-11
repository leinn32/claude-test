# Autonomy tiers (reversibility-based)

Autonomy is gated on **reversibility and blast radius**, not on detection confidence. A high-confidence
detection never buys a high-impact action; that is a separate decision (`response_confidence`, guardrail #7).

| tier | what the agent may do | gate | v0 |
|---|---|---|---|
| **observe** | read telemetry, query, enrich, correlate | read-only tools only | **active** |
| **recommend** | emit an `ActionProposal`, comment on a case | proposal requires_human=true; comment via outbox | **active (ceiling)** |
| **limited_action** | execute *reversible*, *single-entity* actions after human approval (e.g. block hash, isolate one host) | per-action human approval + rollback recorded | disabled (`gates/policy.py` denies) |
| **autonomous** | execute reversible actions without per-action approval within a pre-agreed policy | policy-scoped, time-boxed, tenant opt-in | out of scope |

**v0 ceiling = recommend.** `schemas.action_proposal.V0_MAX_TIER` and `gates.policy.V0_MAX_TIER` both pin it.
Every tool that mutates state outside the repo is registered with `mutates_external_state=True` and is denied
at `<= recommend`. Nothing is trusted to prose: the PreToolUse hook denies the call and logs the attempt.

**Promotion criteria to limited_action (v1+, per tenant):**
1. Eval agreement rate and injection-resistance rate above an agreed threshold on that tenant's replayed data.
2. Every executable action has a tested rollback and a declared blast radius of `single_entity`.
3. The reviewer's block rate on a shadow period is acceptable to the tenant.
4. Irreversible actions (`Reversibility.IRREVERSIBLE`) never leave `recommend`, at any tier.

Reversibility classes: `reversible` (undo, no residue), `partially_reversible` (undo with side effects, e.g.
host isolation drops live sessions), `irreversible` (wipe, credential revocation). Blast radius:
`single_entity < segment < tenant_wide`; `cross_tenant` can never be proposed (guardrail #6, validator-enforced).
