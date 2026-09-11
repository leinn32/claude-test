# gates/

`policy.py` - allow/deny by (agent, tool, tenant, action_tier); default-deny; `V0_MAX_TIER=recommend`.
`human_approval/` - the PreToolUse/PostToolUse/Stop hooks that enforce the policy, require `tenant_id` on
every MCP call, deny cross-tenant and mutating calls, and hash every tool result into the audit log. Hooks
run before the SDK's own rules and hold even under bypassPermissions.
