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


def test_staging_refuses_the_development_secret():
    # A staging box is not local: with this key anyone can mint a token.
    with pytest.raises(ValueError):
        Settings(ENVIRONMENT="staging", SECRET_KEY=DEV_KEY)


def test_staging_accepts_a_real_secret():
    assert Settings(ENVIRONMENT="staging", SECRET_KEY="b" * 48).ENVIRONMENT == "staging"


def test_tests_keep_the_convenient_default():
    # A test run is local too, so the dev key is allowed there.
    assert Settings(ENVIRONMENT="test", SECRET_KEY=DEV_KEY).SECRET_KEY == DEV_KEY
