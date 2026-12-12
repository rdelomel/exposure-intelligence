from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Exposure Intelligence API"
    app_env: str = "development"
    api_prefix: str = "/v1"
    database_url: str = "postgresql+psycopg://exposure:exposure_dev_only@localhost:5432/exposure"
    identifier_hmac_key: str = "development-only-change-this-key"
    log_level: str = "INFO"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()
