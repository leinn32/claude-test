# agentic-soc (v0)

Internal scaffold for Integrity.cx's agentic MDR platform. **v0 is observe + recommend only**, runs against
Integrity's own environment and replayed public datasets. No client data, no production actions.

Quickstart (offline, no credentials):
```bash
uv venv .venv && . .venv/bin/activate && uv pip install -e ".[dev]"
python eval/fixtures/generate.py
python scripts/replay_alert.py --fixture eval/fixtures/alerts/malicious_T1059.001.json
python scripts/run_eval.py
python -m pytest
```

One alert flows: Elastic alert -> `triage` -> `investigation` (subagents log_pull/correlate/timeline) ->
`enrichment` -> `response_recommender` (emits an `ActionProposal`, no execution) -> `reviewer` (fresh context,
can block) -> `report_writer` -> Tracecat comment (outbox in v0) -> append-only hash-chained audit log.

Architecture, guardrails and the SDK facts this is built on: `docs/architecture.md`, `CLAUDE.md`,
`docs/sdk-versions.md`. What is stubbed: `docs/stubs.md`. Autonomy model: `docs/autonomy-tiers.md`.
