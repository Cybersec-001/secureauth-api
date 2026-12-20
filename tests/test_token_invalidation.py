"""Changing the password ends access tokens minted before the change."""
import time

from app.database import SessionLocal
from app.models import User

from tests.conftest import client, login, make_user  # noqa: F401

PW = "strongpass123"
NEW_PW = "an-even-better-password"


def _me(client, token):
    return client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})


def test_password_change_ends_older_access_tokens(client):
    make_user(client)
    tokens = login(client)
    assert _me(client, tokens["access_token"]).status_code == 200

    time.sleep(1.1)  # an access token records whole seconds
    changed = client.post(
        "/auth/change-password",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        json={"current_password": PW, "new_password": NEW_PW},
    )
    assert changed.status_code == 200

    assert _me(client, tokens["access_token"]).status_code == 401

    fresh = client.post("/auth/login", json={"email": "user@example.com", "password": NEW_PW})
    assert fresh.status_code == 200
    assert _me(client, fresh.json()["access_token"]).status_code == 200


def test_a_failed_password_change_leaves_tokens_alone(client):
    make_user(client)
    tokens = login(client)
    bad = client.post(
        "/auth/change-password",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        json={"current_password": "wrong-password", "new_password": NEW_PW},
    )
    assert bad.status_code == 400
    assert _me(client, tokens["access_token"]).status_code == 200
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        assert user.password_changed_at is None
    finally:
        db.close()
