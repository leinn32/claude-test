"""Tenant configuration (guardrail #6). One directory per tenant; no shared state."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

TENANTS_ROOT = Path(__file__).parent


class Credentials(BaseModel):
    env_prefix: str = Field(description="all secrets are read from env vars <PREFIX>_<NAME>; never from files in repo")
    required: list[str] = Field(default_factory=list)


class Isolation(BaseModel):
    memory: Literal["none"] = "none"           # v0: agents have no persistent memory at all
    lake_prefix: str                            # s3://bucket/tenant=<id>/ ; DuckDB views only under this prefix
    elastic_space: str                          # Kibana space / index pattern prefix
    tracecat_workspace: str
    data_region: Literal["ca-central-1", "us-east-1", "mx-central-1"] = "ca-central-1"


class TenantConfig(BaseModel):
    tenant_id: str = Field(pattern=r"^[a-z0-9_-]{2,32}$")
    display_name: str
    autonomy_ceiling: Literal["observe", "recommend", "limited_action", "autonomous"] = "recommend"
    credentials: Credentials
    isolation: Isolation
    fixtures: dict[str, str] = Field(default_factory=dict, description="offline fixture roots, relative to repo")

    def secret(self, name: str) -> str | None:
        return os.environ.get(f"{self.credentials.env_prefix}_{name}")


def load_tenant(tenant_id: str) -> TenantConfig:
    p = TENANTS_ROOT / tenant_id / "tenant.yaml"
    if not p.exists():
        raise FileNotFoundError(f"unknown tenant '{tenant_id}' (no {p})")
    cfg = TenantConfig.model_validate(yaml.safe_load(p.read_text(encoding="utf-8")))
    if cfg.tenant_id != tenant_id:
        raise ValueError(f"tenant.yaml tenant_id '{cfg.tenant_id}' != directory '{tenant_id}'")
    return cfg
