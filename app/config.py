from pathlib import Path

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    model_config = {
        "env_file": str(Path(__file__).resolve().parent.parent / ".env"),
        "env_file_encoding": "utf-8",
        "extra": "ignore",
    }

    # LLM API Keys
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    opencode_api_key: str = ""
    opencode_base_url: str = "https://opencode.ai/zen/go/v1"
    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai"

    # Database
    database_url: str = "sqlite+aiosqlite:///./alak.db"

    # Qdrant
    qdrant_url: str = "http://localhost:6333"
    qdrant_api_key: str = ""

    # Neo4j
    neo4j_url: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "password"

    # Workflow integrations
    slack_webhook_url: str = ""
    dashboard_url: str = "http://localhost:8000"

    # Redis
    redis_url: str = "redis://localhost:6379/0"

    # JWT
    jwt_secret_key: str = "change-me-in-production"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # Oracle
    oracle_min_confidence: int = 60
    oracle_hitl_enabled: bool = True
    oracle_max_evidence_items: int = 10
    oracle_rate_limit: int = 60
    oracle_rate_burst: int = 20
    oracle_rate_limit_enabled: bool = True

    # Fusion weights
    weight_consensus: float = 0.35
    weight_evidence: float = 0.30
    weight_history: float = 0.20
    weight_coverage: float = 0.15

    # Multi-tenant auth
    tenant_default_plan: str = "free"
    api_key_expiry_days: int = 365
    refresh_token_expire_days: int = 7

    # Rate limits by plan
    rate_limit_free: int = 10
    rate_limit_pro: int = 60
    rate_limit_enterprise: int = 300

    # Usage tracking
    usage_log_retention_days: int = 90
    usage_log_enabled: bool = True
    usage_quota_free: int = 3000
    usage_quota_pro: int = 300000
    usage_quota_enterprise: int = 99999999

    # Stripe billing
    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    stripe_price_id_hobby_monthly: str = ""
    stripe_price_id_hobby_yearly: str = ""
    stripe_price_id_pro_monthly: str = ""
    stripe_price_id_pro_yearly: str = ""
    stripe_price_id_enterprise_monthly: str = ""
    stripe_price_id_enterprise_yearly: str = ""
    stripe_trial_days: int = 14

    # CORS
    cors_origins: list[str] = [
        "http://localhost",
        "http://localhost:8000",
        "http://localhost:3000",
        "https://kohnex.com",
        "https://www.kohnex.com",
    ]

    # OAuth
    google_client_id: str = ""
    google_client_secret: str = ""
    github_client_id: str = ""
    github_client_secret: str = ""


settings = Settings()
