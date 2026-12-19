"""Startup configuration guards."""
import pytest

from app.config import Settings

DEV_KEY = "dev-only-insecure-key-change-me"


def test_production_refuses_the_development_secret():
    with pytest.raises(ValueError):
        Settings(ENVIRONMENT="production", SECRET_KEY=DEV_KEY)


def test_production_accepts_a_real_secret():
    settings = Settings(ENVIRONMENT="production", SECRET_KEY="a" * 48)
    assert settings.ENVIRONMENT == "production"


def test_development_keeps_the_convenient_default():
    # the shipped default is the dev key; only production refuses it
    assert Settings.model_fields["SECRET_KEY"].default == DEV_KEY
    assert Settings().ENVIRONMENT == "development"
