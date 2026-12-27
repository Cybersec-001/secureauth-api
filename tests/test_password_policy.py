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


def test_register_rejects_a_password_of_spaces(client):
    # The length rule counts the spaces, so "          " used to be accepted.
    resp = client.post("/auth/register",
                       json={"email": "spaces@example.com", "password": "          "})
    assert resp.status_code == 400
    assert "spaces" in resp.json()["detail"]


def test_change_password_rejects_a_new_password_of_spaces(client):
    make_user(client)
    tokens = login(client)
    resp = client.post("/auth/change-password",
                       headers={"Authorization": f"Bearer {tokens['access_token']}"},
                       json={"current_password": "strongpass123", "new_password": "        "})
    assert resp.status_code == 400
    assert "spaces" in resp.json()["detail"]


def test_a_password_longer_than_bcrypt_handles_is_refused(client):
    # bcrypt raises on anything over 72 bytes, so this used to be a 500.
    too_long = "a" * 100
    r = client.post("/auth/register", json={"email": "long@example.com", "password": too_long})
    assert r.status_code == 400
    assert "72" in r.json()["detail"]


def test_a_long_password_at_login_is_a_401_not_a_crash(client):
    # passlib's bcrypt backend raises PasswordSizeError past its limit, so a
    # pasted 5000-character password came back as a 500.
    make_user(client)
    r = client.post("/auth/login",
                    json={"email": "user@example.com", "password": "a" * 5000})
    assert r.status_code == 401


def test_change_password_refuses_a_long_current_password(client):
    make_user(client)
    tokens = login(client)
    r = client.post("/auth/change-password",
                    headers={"Authorization": f"Bearer {tokens['access_token']}"},
                    json={"current_password": "a" * 5000, "new_password": "newstrongpass1"})
    assert r.status_code == 400
