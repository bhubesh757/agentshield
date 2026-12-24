"""Settings (env per blueprint s21 + team additions). Never log the Settings object."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(os.environ.get("AGENTSHIELD_REPO_ROOT") or Path(__file__).resolve().parents[2])
DEV_JWT_SECRET = "dev-only-insecure-jwt-secret-change-me-0123456789"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", populate_by_name=True)

    APP_ENV: str = "development"
    # App connections (restricted role agentshield_app). DATABASE_ADMIN_URL = owner role for
    # migrations and seeding; falls back to DATABASE_URL.
    DATABASE_URL: str = "postgresql://agentshield_app:agentshield_app_dev@127.0.0.1:5432/agentshield"
    DATABASE_ADMIN_URL: str | None = Field(default=None, validation_alias=AliasChoices("DATABASE_ADMIN_URL", "MIGRATION_DATABASE_URL"))
    JWT_SECRET: str | None = None
    JWT_TTL_SECONDS: int = 900
    AGENT_TOKEN_TTL_SECONDS: int = 3600
    STEP_UP_TTL_SECONDS: int = 300
    LLM_PROVIDER: str = Field(default="none", validation_alias=AliasChoices("LLM_PROVIDER", "AGENTSHIELD_LLM"))
    OLLAMA_BASE_URL: str = Field(default="http://127.0.0.1:11434", validation_alias=AliasChoices("OLLAMA_BASE_URL", "OLLAMA_URL"))
    LLM_MODEL: str = Field(default="", validation_alias=AliasChoices("LLM_MODEL", "OLLAMA_MODEL"))
    POLICY_MODE: str = "default_deny"
    AUDIT_REDACTION_ENABLED: bool = True
    APPROVAL_TTL_SECONDS: int = Field(default=300, ge=30, le=86400)
    MAX_AGENT_STEPS: int = 12
    MAX_AGENT_RUNTIME_SECONDS: int = 120
    DEV_SEED_PASSWORD: str = "agentshield-dev"
    MOCK_MCP_TOKEN: str = "dev-gateway-token"
    MOCK_MCP_BASE_URL: str = Field(default="http://127.0.0.1:9100", validation_alias=AliasChoices("MOCK_MCP_BASE_URL", "MOCK_MCP_URL"))
    MCP_TIMEOUT_SECONDS: float = 10.0
    # D-024: operator-configured MCP upstreams, JSON list of {ref, url_prefix, token, allow_private?}.
    # A tenant-registered server must sit under one of these prefixes; only that upstream's token is sent.
    # Unset in development -> one dev upstream "mock" = MOCK_MCP_BASE_URL + MOCK_MCP_TOKEN (allow_private).
    # Unset elsewhere -> no upstreams (every MCP call fails closed).
    MCP_UPSTREAMS: str | None = None
    MAX_REQUEST_BODY_BYTES: int = 1024 * 1024
    SEED_FILE: str = str(REPO_ROOT / "seed" / "demo.yaml")
    POLICY_FILE: str = Field(default="", description="defaults to $POLICY_DIR/default.yaml or <repo>/policies/default.yaml")
    POLICY_DIR: str = str(REPO_ROOT / "policies")
    AUTO_SEED: bool = True
    DB_POOL_SIZE: int = 10

    @model_validator(mode="after")
    def _check(self) -> Settings:
        if not self.JWT_SECRET:
            if self.APP_ENV != "development":
                raise ValueError("JWT_SECRET is required outside APP_ENV=development")
            self.JWT_SECRET = DEV_JWT_SECRET
        if self.APP_ENV != "development" and len(self.JWT_SECRET) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters")
        from agentshield.adapters.upstreams import parse_upstreams

        parse_upstreams(self)  # malformed MCP_UPSTREAMS -> refuse to start
        return self

    @property
    def policy_path(self) -> str:
        return self.POLICY_FILE or str(Path(self.POLICY_DIR) / "default.yaml")

    @property
    def is_dev(self) -> bool:
        return self.APP_ENV == "development"

    @property
    def admin_url(self) -> str:
        return self.DATABASE_ADMIN_URL or self.DATABASE_URL


def with_driver(url: str, driver: str) -> str:
    """postgresql://... -> postgresql+<driver>://... (keeps query, e.g. ?host=/socket/dir)."""
    parts = urlsplit(url)
    scheme = parts.scheme.split("+")[0]
    if scheme == "postgres":
        scheme = "postgresql"
    return urlunsplit((f"{scheme}+{driver}", parts.netloc, parts.path, parts.query, parts.fragment))


@lru_cache
def get_settings() -> Settings:
    return Settings()
