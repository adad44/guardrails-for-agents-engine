from urllib.parse import urlparse

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Agent Policy & Guardrails Engine"
    environment: str = "dev"
    database_url: str = "sqlite:///./guardrails.db"

    model_config = SettingsConfigDict(env_prefix="GUARDRAILS_", env_file=".env", extra="ignore")

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value: str) -> str:
        allowed = {"dev", "test", "staging", "prod"}
        if value not in allowed:
            raise ValueError(f"environment must be one of: {', '.join(sorted(allowed))}")
        return value

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        parsed = urlparse(value)
        allowed_schemes = {"sqlite", "postgresql", "postgresql+psycopg"}
        if parsed.scheme not in allowed_schemes:
            raise ValueError(
                f"database_url scheme must be one of: {', '.join(sorted(allowed_schemes))}"
            )
        return value


settings = Settings()
