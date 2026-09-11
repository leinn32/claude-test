# tenants/_template

Contract for a tenant directory:

- `tenant.yaml` validated by `tenants/loader.py::TenantConfig`.
- Secrets are **only** environment variables named `<env_prefix>_<NAME>`; the repo holds names, never values.
- `isolation.*` values are the *only* scoping inputs the MCP servers accept. A server bound to tenant A is constructed
  with A's config and rejects any call whose `tenant_id != A`; the PreToolUse hook rejects it earlier.
- `memory: none` in v0. When agent memory is introduced it must be keyed under the tenant and never shared.
- `autonomy_ceiling` cannot exceed the deployment ceiling in `gates/policy.py` (`V0_MAX_TIER`); the lower wins.
