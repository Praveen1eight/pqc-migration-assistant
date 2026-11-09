from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # App
    app_name: str = "PQC Migration Assistant"
    app_version: str = "0.1.0"
    debug: bool = False

    # Database
    # Postgres URL for production (asyncpg driver).
    # Tests override this with an in-memory SQLite URL via conftest.py.
    database_url: str = "postgresql+asyncpg://pqc:pqc@localhost:5432/pqcdb"

    # CORS — comma-separated origins
    cors_origins: str = "http://localhost:5173"

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings singleton."""
    return Settings()
