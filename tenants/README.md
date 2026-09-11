# tenants/

One directory per tenant, validated by `loader.py`. `_template/` is the contract; `integrity/` is the v0
tenant. Secrets are environment variables named `<env_prefix>_<NAME>` - names live here, values never do.
No shared agent memory across tenants (`isolation.memory: none` in v0).
