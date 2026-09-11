# agents/

One directory per role. Each role owns `SKILL.md` (contract), `prompt.md` (system prompt, loaded at import),
`agent.py` (`NAME`, `SYSTEM_PROMPT`, a `run(ctx, runner, ...)` coroutine, and an `offline_impl` rule-based
stand-in that returns the same output schema the model must). `common/` holds the injection scanner, the
prompt builder, cost accounting and the runtime (OfflineRunner / SdkRunner / ToolBroker). `pipeline.py` wires
them for one tenant + one alert. Agents exchange only `schemas/` models - never prose.
