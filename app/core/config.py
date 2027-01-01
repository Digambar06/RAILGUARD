"""Application configuration loaded strictly from environment variables."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    railguard_env: str = Field(default="development", alias="RAILGUARD_ENV")
    railguard_app_name: str = Field(default="RAILGUARD", alias="RAILGUARD_APP_NAME")
    railguard_issuer: str = Field(default="RAILGUARD-DEMO-ISSUER-IN", alias="RAILGUARD_ISSUER")
    railguard_key_id: str = Field(default="rg-demo-2027-k1", alias="RAILGUARD_KEY_ID")

    database_url: str = Field(default="sqlite:///./railguard.db", alias="DATABASE_URL")

    railguard_session_secret: str = Field(default="", alias="RAILGUARD_SESSION_SECRET")
    railguard_session_expire_minutes: int = Field(default=480, alias="RAILGUARD_SESSION_EXPIRE_MINUTES")
    railguard_cookie_secure: bool = Field(default=False, alias="RAILGUARD_COOKIE_SECURE")

    railguard_ed25519_private_key_b64: str = Field(default="", alias="RAILGUARD_ED25519_PRIVATE_KEY_B64")
    railguard_ed25519_private_key_path: str = Field(
        default=".local_keys/ed25519_private.pem",
        alias="RAILGUARD_ED25519_PRIVATE_KEY_PATH",
    )
    railguard_trusted_public_keys_json: str = Field(default="", alias="RAILGUARD_TRUSTED_PUBLIC_KEYS_JSON")

    railguard_seed_demo: bool = Field(default=True, alias="RAILGUARD_SEED_DEMO")

    # Optional production bootstrap credentials (env-only)
    railguard_admin_username: str = Field(default="", alias="RAILGUARD_ADMIN_USERNAME")
    railguard_admin_email: str = Field(default="", alias="RAILGUARD_ADMIN_EMAIL")
    railguard_admin_password: str = Field(default="", alias="RAILGUARD_ADMIN_PASSWORD")
    railguard_operator_username: str = Field(default="", alias="RAILGUARD_OPERATOR_USERNAME")
    railguard_operator_email: str = Field(default="", alias="RAILGUARD_OPERATOR_EMAIL")
    railguard_operator_password: str = Field(default="", alias="RAILGUARD_OPERATOR_PASSWORD")
    railguard_inspector_username: str = Field(default="", alias="RAILGUARD_INSPECTOR_USERNAME")
    railguard_inspector_email: str = Field(default="", alias="RAILGUARD_INSPECTOR_EMAIL")
    railguard_inspector_password: str = Field(default="", alias="RAILGUARD_INSPECTOR_PASSWORD")

    railguard_allowed_origins: str = Field(
        default="http://127.0.0.1:8000,http://localhost:8000",
        alias="RAILGUARD_ALLOWED_ORIGINS",
    )

    railguard_rate_limit_login_per_min: int = Field(default=15, alias="RAILGUARD_RATE_LIMIT_LOGIN_PER_MIN")
    railguard_rate_limit_verify_per_min: int = Field(default=120, alias="RAILGUARD_RATE_LIMIT_VERIFY_PER_MIN")
    railguard_rate_limit_api_per_min: int = Field(default=180, alias="RAILGUARD_RATE_LIMIT_API_PER_MIN")

    railguard_snapshot_ttl_hours: int = Field(default=24, alias="RAILGUARD_SNAPSHOT_TTL_HOURS")

    @field_validator("railguard_env")
    @classmethod
    def validate_env(cls, value: str) -> str:
        norm = value.strip().lower()
        if norm not in {"development", "test", "production"}:
            raise ValueError("RAILGUARD_ENV must be development, test, or production")
        return norm

    @property
    def is_production(self) -> bool:
        return self.railguard_env == "production"

    @property
    def is_development(self) -> bool:
        return self.railguard_env == "development"

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def normalized_database_url(self) -> str:
        url = self.database_url.strip()
        # Normalize Supabase/Render postgres:// URLs to SQLAlchemy psycopg3 dialect
        if url.startswith("postgres://"):
            return "postgresql+psycopg://" + url[len("postgres://") :]
        if url.startswith("postgresql://") and "+psycopg" not in url:
            return "postgresql+psycopg://" + url[len("postgresql://") :]
        return url

    @property
    def allowed_origins_list(self) -> List[str]:
        return [o.strip() for o in self.railguard_allowed_origins.split(",") if o.strip()]

    @property
    def resolved_cookie_secure(self) -> bool:
        return True if self.is_production else bool(self.railguard_cookie_secure)

    def resolve_session_secret(self) -> str:
        if self.railguard_session_secret and len(self.railguard_session_secret) >= 24:
            return self.railguard_session_secret
        if self.is_production:
            raise RuntimeError(
                "RAILGUARD_SESSION_SECRET must be set to a strong secret (>=24 chars) in production."
            )
        # Persist dev-only ephemeral secret in .local_keys so restarts don't immediately break sessions
        key_dir = BASE_DIR / ".local_keys"
        key_dir.mkdir(parents=True, exist_ok=True)
        secret_file = key_dir / "dev_session_secret.txt"
        if secret_file.exists():
            val = secret_file.read_text(encoding="utf-8").strip()
            if len(val) >= 24:
                return val
        val = secrets.token_urlsafe(48)
        secret_file.write_text(val, encoding="utf-8")
        try:
            os.chmod(secret_file, 0o600)
        except OSError:
            pass
        return val


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
