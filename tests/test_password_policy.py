"""The email address is never an acceptable password."""
from tests.conftest import client, login, make_user  # noqa: F401


def test_register_rejects_the_email_as_the_password(client):
    resp = client.post("/auth/register",
                       json={"email": "someone@example.com", "password": "Someone@Example.com"})
    assert resp.status_code == 400
    assert "email address" in resp.json()["detail"]
    assert client.post("/auth/login",
                       json={"email": "someone@example.com", "password": "Someone@Example.com"}).status_code == 401


def test_change_password_rejects_the_email(client):
    make_user(client)
    tokens = login(client)
    resp = client.post("/auth/change-password",
                       headers={"Authorization": f"Bearer {tokens['access_token']}"},
                       json={"current_password": "strongpass123", "new_password": "user@example.com"})
    assert resp.status_code == 400
    assert "email address" in resp.json()["detail"]


def test_an_ordinary_password_is_still_accepted(client):
    assert client.post("/auth/register",
                       json={"email": "fine@example.com", "password": "not-the-address-1"}).status_code == 201
