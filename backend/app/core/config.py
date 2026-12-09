from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "development"
    app_secret_key: str = "CHANGE_ME"
    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_database: str = "secureaccess"
    vault_encryption_key: str = ""
    cors_origins: str = "http://localhost:5173"
    session_ttl_hours: int = 8

    # --- Restaurant review (talks to Food Atlas' private admin API) -----------------------
    food_atlas_api_url: str = ""  # e.g. https://food-atlas-api.example.com  (no trailing slash)
    food_atlas_timeout_seconds: int = 45  # free hosts can take ~30-50s to wake from sleep
    # PRIVATE half of the Ed25519 key pair. Never commit it. Generate with:
    #   python -m app.scripts.generate_signing_keys
    admin_signing_private_key: str = ""
    admin_token_issuer: str = "secureaccess"
    admin_token_audience: str = "food-atlas-admin"
    admin_token_ttl_seconds: int = 60
    # When true, an administrator must have MFA enabled to approve/reject restaurants.
    require_mfa_for_review: bool = False

    # --- Login hardening ---------------------------------------------------------------------
    allow_self_registration: bool = False  # public sign-up creates accounts on an admin console: off by default
    login_window_minutes: int = 15
    login_max_failures: int = 5  # per (IP + username)
    login_max_failures_per_username: int = 20  # across all IPs (slows distributed guessing)
    login_max_failures_per_ip: int = 30  # per IP across usernames

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"


def startup_problems(s: Settings) -> list[str]:
    """Unsafe configuration. In production these stop the app from starting; in
    development they are printed as warnings."""
    problems = []
    if s.app_secret_key in ("", "CHANGE_ME", "REPLACE_WITH_A_LONG_RANDOM_SECRET") or len(s.app_secret_key) < 32:
        problems.append("APP_SECRET_KEY is missing, a placeholder, or shorter than 32 characters.")
    if s.vault_encryption_key.strip() in ("", "REPLACE_WITH_FERNET_KEY"):
        problems.append("VAULT_ENCRYPTION_KEY is not set.")
    url = s.food_atlas_api_url.strip()
    if url:
        local = url.startswith(("http://localhost", "http://127.0.0.1"))
        if not url.startswith("https://") and not local:
            problems.append("FOOD_ATLAS_API_URL must use https:// (admin tokens must not travel over plain http).")
        if not s.admin_signing_private_key.strip():
            problems.append("FOOD_ATLAS_API_URL is set but ADMIN_SIGNING_PRIVATE_KEY is empty.")
    return problems


settings = Settings()
