"""Changing the password clears the failed-login counter for that account."""
from app import auth
from app.ratelimit import limiter

from tests.conftest import client, login, make_user  # noqa: F401

NEW_PASSWORD = "brand-new-pass-123"


def _attempt(client, password):
    # the per-IP limiter would answer first and hide the per-account rule
    limiter.reset()
    return client.post("/auth/login", json={"email": "user@example.com", "password": password})


def test_new_password_works_right_after_a_change_while_locked_out(client):
    make_user(client)
    tokens = login(client)
    for _ in range(auth.LOGIN_MAX_FAILURES):
        assert _attempt(client, "wrong-password-1").status_code == 401
    assert _attempt(client, "wrong-password-1").status_code == 429

    changed = client.post("/auth/change-password",
                          json={"current_password": "strongpass123", "new_password": NEW_PASSWORD},
                          headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert changed.status_code == 200, changed.text

    after = _attempt(client, NEW_PASSWORD)
    assert after.status_code == 200, after.text


def test_a_wrong_guess_after_the_change_still_counts(client):
    make_user(client)
    tokens = login(client)
    client.post("/auth/change-password",
                json={"current_password": "strongpass123", "new_password": NEW_PASSWORD},
                headers={"Authorization": f"Bearer {tokens['access_token']}"})
    for _ in range(auth.LOGIN_MAX_FAILURES):
        _attempt(client, "wrong-password-1")
    locked = _attempt(client, NEW_PASSWORD)
    assert locked.status_code == 429
