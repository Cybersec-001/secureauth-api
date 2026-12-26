from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """App configuration, read from environment variables or a .env file."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Defaults keep local development and tests friction-free;
    # production must override these via real environment variables.
    DATABASE_URL: str = "sqlite:///./secureauth.db"
    SECRET_KEY: str = "dev-only-insecure-key-change-me"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ENVIRONMENT: str = "development"

    def model_post_init(self, __context) -> None:
        # Shipping the dev key would let anyone mint tokens, so refuse to start
        # with it anywhere but a local development or test run. "staging" is
        # not local: a staging box with this key hands out forgeable tokens.
        if self.SECRET_KEY == "dev-only-insecure-key-change-me" and self.ENVIRONMENT not in ("development", "test"):
            raise ValueError(
                "SECRET_KEY must be set to a real secret unless ENVIRONMENT is development or test")


settings = Settings()
