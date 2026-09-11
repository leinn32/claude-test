# SDK versions verified for this scaffold

Verified **2026-09-11** against the installed package and the live docs. The Agent SDK
moved fast in 2025-2026; nothing below is from training memory - each row was checked
against the installed `claude_agent_sdk` (introspected dataclasses/TypedDicts) or the doc
URL listed.

## Installed
| component | version | source |
|---|---|---|
| `claude-agent-sdk` (Python) | **0.2.152** | `pip show` / `pypi.org/pypi/claude-agent-sdk/json` |
| bundled Claude Code CLI | **2.1.268** | `claude --version` |
| pydantic | 2.13.5 | installed |
| duckdb | 1.5.5 | installed |
| Python | 3.11.15 | runtime |

## Docs consulted (all redirect docs.claude.com -> code.claude.com/docs/en/agent-sdk)
| topic | URL |
|---|---|
| Python reference | https://code.claude.com/docs/en/agent-sdk/python |
| Hooks | https://code.claude.com/docs/en/agent-sdk/hooks |
| Subagents | https://code.claude.com/docs/en/agent-sdk/subagents |
| Permissions | https://code.claude.com/docs/en/agent-sdk/permissions |
| Structured outputs | https://code.claude.com/docs/en/agent-sdk/structured-outputs |
| MCP | https://code.claude.com/docs/en/agent-sdk/mcp |
| Sessions | https://code.claude.com/docs/en/agent-sdk/sessions |
| Cost tracking | https://code.claude.com/docs/en/agent-sdk/cost-tracking |

## API facts this code relies on (verified)
- **`query(*, prompt, options, transport)`** async iterator; **`ClaudeSDKClient`** async context manager with
  `connect/query/receive_response/receive_messages/get_mcp_status/set_permission_mode/disconnect`.
- **`ClaudeAgentOptions`** fields used: `system_prompt, allowed_tools, disallowed_tools, permission_mode,
  hooks, mcp_servers, agents, output_format, max_turns, max_budget_usd, model, setting_sources, env`.
  All confirmed present on the installed dataclass.
- **`permission_mode`** values: `default, acceptEdits, plan, bypassPermissions, dontAsk, auto`. We use
  **`dontAsk`** so anything not pre-approved is denied, never prompted (headless).
- **Deny/allow precedence**: PreToolUse hooks run *before* deny/allow rules and permission mode; a hook
  deny holds even in `bypassPermissions`. That is why `gates/policy.py` is enforced in the hook.
- **`AgentDefinition`** fields (camelCase in Python to match wire): `description, prompt, tools,
  disallowedTools, model, skills, memory, mcpServers, initialPrompt, maxTurns, background, effort, permissionMode`.
  Subagents get a **fresh context window**; only the Agent-tool prompt string crosses the boundary.
  Subagent tool set = `tools` if given, else inherited; a left-out tool isn't in the subagent's session.
- **Subagent invocation tool** appears as **`Agent`** in tool_use blocks (was `Task` before CLI 2.1.63);
  still `Task` in the `system:init` tools list. Messages from inside a subagent carry `parent_tool_use_id`.
- **Hooks**: events `PreToolUse, PostToolUse, PostToolUseFailure, UserPromptSubmit, Stop, SubagentStop,
  PreCompact, Notification, SubagentStart, PermissionRequest`. Callback signature
  `async (input_data: dict, tool_use_id: str|None, context: HookContext) -> dict`.
  PreToolUse input keys: `session_id, transcript_path, cwd, permission_mode, agent_id, agent_type,
  hook_event_name, tool_name, tool_input, tool_use_id`. `agent_id`/`agent_type` are populated when the
  hook fires inside a subagent. Deny shape:
  `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":...}}`
  (`permissionDecision` in {allow, deny, ask, defer}).
- **MCP**: stdio `{"command","args","env"}`; http `{"type":"http","url","headers"}`; sse `{"type":"sse",...}`;
  in-process `create_sdk_mcp_server(name, version, tools)` -> `{"type":"sdk","name","instance"}`.
  `@tool(name, description, input_schema)`; result shape `{"content":[{"type":"text","text":...}]}`.
  Tool names in `allowed_tools`: `mcp__<server>__<tool>` (wildcards only after a literal `mcp__server__`).
- **Structured outputs**: `output_format={"type":"json_schema","schema": <JSON Schema>}`; result on
  `ResultMessage.structured_output`; `subtype=="success"` AND non-null `structured_output` required.
- **Cost**: `ResultMessage.total_cost_usd` (client-side *estimate*, not billing), `.usage`, `.model_usage`
  (per model; includes subagents - `usage` alone undercounts subagents). Per-step usage on
  `AssistantMessage.usage`/`.message_id`; dedup by message_id; output_tokens per step is a placeholder.
- **Subagent caps**: env `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH`, `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS`;
  query option `max_budget_usd`. `CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS=1` removes the default general-purpose agent.

## UNVERIFIED / open risks
- **JSON Schema draft**: the SDK validates structured-output schemas with **draft-07**; pydantic v2
  `model_json_schema()` emits `$defs`/`$ref` (2019-09/2020-12 style) and no `$schema`. It did not declare a
  newer version, so it may be accepted, but nested `$ref` handling under the draft-07 validator is
  **UNVERIFIED** (no API run this session). If rejected, flatten with a draft-07 converter before passing.
- **SDK-mode pipeline not executed**: no `ANTHROPIC_API_KEY`/OAuth in this environment. `SdkRunner` option
  construction is dry-validated (all keys accepted by the 0.2.152 dataclass) but a live run is UNVERIFIED.
- **Dotted AgentDefinition keys** (`"investigation.log_pull"`) as `agents` map keys: accepted by the
  dataclass; whether the CLI's Agent tool resolves a dotted `subagent_type` is UNVERIFIED. Fallback: rename
  to flat keys and keep the dotted name only in `gates/policy.py`.
- **`agent_type` value for the top-level agent**: docs say `agent_id`/`agent_type` are populated *inside a
  subagent*; the exact string for the main thread is UNVERIFIED, so the hook resolver treats
  `main`/`general-purpose`/empty as top-level.
- **arXiv 2605.24421 / 2607.14493**: the egress proxy denies arxiv.org, so the injection taxonomy names
  (S1-S4) are taken from the task brief, not re-read from the papers. Marked `# UNVERIFIED:` in
  `agents/common/injection_scan.py`.
