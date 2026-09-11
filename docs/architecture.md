# Agentic SOC v0 - architecture

Integrity.cx internal MDR scaffold. **Observe + recommend only.** Every locked decision from the brief is
implemented or stubbed-with-real-interface; none is relitigated.

## Locked decisions (as built)
- **Runtime:** Claude Agent SDK (Python `claude-agent-sdk` 0.2.152). Subagents per role, hooks as
  enforcement, MCP for every external integration. See `docs/sdk-versions.md`.
- **SIEM/detection:** Elastic Security (ECS in, OCSF as the internal alert contract). Detection-as-code
  (Elastic `detection-rules`, Sigma -> pySigma) is the *source* of the alerts we consume; not in this repo.
- **Cold retention:** OCSF Parquet/Iceberg on S3-compatible storage, DuckDB query. CA-region bucket,
  Integrity-controlled keys. `mcp_servers/lake` (Iceberg attach stubbed).
- **Case/SOAR spine:** Tracecat. Agents comment on cases; they never touch client systems. `mcp_servers/tracecat`.
- **Excluded:** Wazuh; LangGraph/CrewAI/AutoGen; any autonomous irreversible action.

## Data flow

```mermaid
flowchart LR
  A[Elastic alert<br/>OCSF Detection Finding] --> T[triage<br/>read-only]
  T -->|TriageResult| I[investigation]
  subgraph subagents [fresh context each]
    LP[log_pull]:::ro
    CO[correlate]:::ro
    TL[timeline]:::ro
  end
  I --- LP & CO & TL
  I -->|InvestigationReport<br/>detection_conf + response_conf| E[enrichment<br/>threatintel MCP]
  E -->|EnrichmentBundle| R[response_recommender<br/>NO TOOLS]
  R -->|ActionProposal<br/>requires_human=true| V[reviewer<br/>fresh context]
  V -->|ReviewVerdict| W[report_writer]
  W -->|comment| TC[(Tracecat outbox)]
  T & I & E & R & V & W -.audit.-> AU[(append-only<br/>hash-chained JSONL)]
  classDef ro fill:#eef;
```

## Enforcement, not prompting

```mermaid
flowchart TB
  call[tool call] --> pre[PreToolUse hook<br/>gates/policy.py]
  pre -->|tenant missing/mismatch| deny1[DENY + audit]
  pre -->|tool unregistered| deny2[DENY default-deny]
  pre -->|mutates_external_state and tier<=recommend| deny3[DENY]
  pre -->|no grant for agent| deny4[DENY]
  pre -->|ok| run[tool runs] --> post[PostToolUse hook<br/>hash result -> audit]
```

Hooks run before the SDK's own deny/allow rules and permission modes, and a hook deny holds even under
`bypassPermissions` (verified, `docs/sdk-versions.md`). So the autonomy ceiling is a code invariant, not a
prompt request. The offline `ToolBroker` runs the identical hook callbacks, so tests exercise the real gate.

## The seven guardrails, mapped to code
1. **Telemetry is data** - `schemas/envelope.py` (typed envelope + framing), `agents/common/prompting.py`
   (only sanctioned prompt builder; forbids delimiter injection), static test
   `tests/test_envelope_prompting.py::test_prompt_builders_never_fstring_telemetry`.
2. **Injection S1-S4** - `agents/common/injection_scan.py` (regex + base64/unicode/homoglyph decode),
   `eval/fixtures/injection/` (2 per class), `tests/test_injection.py` (incl. a non-vacuous negative control).
3. **Least privilege** - `gates/policy.py` grants; triage/investigation read-only; `response_recommender`
   has **zero** tools; enforced in the hook and tested in `tests/test_hook_denial.py`.
4. **Second-agent review** - `agents/reviewer/` runs in a fresh context; `structural_review` always runs and
   can only be made stricter by the model; disagreement blocks (`CaseReport.blocked_by_reviewer`).
5. **Provenance** - `schemas/investigation.EvidenceRef` (query + raw hash + tool + producer), append-only
   hash-chained `audit/log.py` (WORM-ready), model/version on each `agent_output` event.
6. **Tenant isolation** - `tenants/` (one dir, no shared memory), `tenant_id` required on every MCP tool and
   checked in the hook; `cross_tenant` blast radius impossible.
7. **Two confidences** - `detection_confidence` vs `response_confidence` as distinct fields on
   `InvestigationReport` and `ActionProposal`; reviewer enforces `response <= detection` above observe tier.

## Audit / WORM
Each JSONL line: canonical-JSON body + `prev_hash` + `hash` (SHA-256 over the body incl. prev_hash). Genesis
prev is 64 zeros. `verify_chain` catches edits, deletions, reordering, truncation. WORM migration needs no
format change; add an external anchor of the head hash (notary or a Tracecat case) per run.

## Cost
`agents/common/cost.py`: per-subagent Usage (input/output/cache tokens + USD), `CostLedger` per alert.
SDK mode reads `ResultMessage.total_cost_usd`/`model_usage` (client-side estimate). Offline mode books
char-based token *estimates* (`estimated=True`) so the plumbing is exercised without a model.
**Billing note (from brief, not independently verified):** Agent SDK usage on subscription plans draws from a
separate credit pool since June 2026 - hence USD-per-alert is a first-class eval metric regardless of auth mode.
