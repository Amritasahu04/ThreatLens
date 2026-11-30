from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "ThreatLens"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = False

    # HTTP configuration
    REQUEST_TIMEOUT: float = Field(
        default=10.0, ge=1, le=30
    )

    MAX_CONCURRENT_REQUESTS: int = Field(
        default=5, ge=1, le=20
    )

    REQUESTS_PER_SECOND: float = Field(
        default=3.0, ge=0.5, le=10
    )

    MAX_RESPONSE_SIZE: int = Field(
        default=2_000_000, ge=1024, le=5_000_000
    )

    # Scanner configuration
    MAX_SCAN_PAGES: int = Field(
        default=100, ge=1, le=200
    )

    MAX_CRAWL_DEPTH: int = Field(
        default=3, ge=0, le=5
    )

    MAX_REDIRECTS: int = Field(
        default=5, ge=0, le=5
    )

    # Memory protection
    MAX_CRAWL_RESPONSE_BYTES: int = Field(
        default=25_000_000,
        ge=1_000_000,
        le=50_000_000
    )

    # Security configuration
    VERIFY_SSL: bool = True
    FOLLOW_REDIRECTS: bool = False

    USER_AGENT: str = "ThreatLens/0.1.0"

    # Logging configuration
    LOG_LEVEL: str = "INFO"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()