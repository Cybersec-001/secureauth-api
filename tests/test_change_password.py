"""POST /auth/change-password: verification, validation and session revocation."""
import time

from tests.conftest import login, make_user


def _auth(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _change(client, tokens, current="strongpass123", new="brandnewpass456"):
    return client.post(
        "/auth/change-password",
        json={"current_password": current, "new_password": new},
        headers=_auth(tokens),
    )


def test_change_password_lets_user_log_in_with_new_password_only(client):
    make_user(client)
    tokens = login(client)
    assert _change(client, tokens).status_code == 200

    old = client.post("/auth/login", json={"email": "user@example.com", "password": "strongpass123"})
    assert old.status_code == 401
    new = client.post("/auth/login", json={"email": "user@example.com", "password": "brandnewpass456"})
    assert new.status_code == 200


def test_wrong_current_password_is_rejected_and_nothing_changes(client):
    make_user(client)
    tokens = login(client)
    assert _change(client, tokens, current="not-the-password").status_code == 400
    assert client.post("/auth/login", json={"email": "user@example.com", "password": "strongpass123"}).status_code == 200


def test_new_password_must_differ_and_meet_minimum_length(client):
    make_user(client)
    tokens = login(client)
    assert _change(client, tokens, new="strongpass123").status_code == 400
    assert _change(client, tokens, new="short").status_code == 422


def test_requires_authentication(client):
    r = client.post(
        "/auth/change-password",
        json={"current_password": "strongpass123", "new_password": "brandnewpass456"},
    )
    assert r.status_code == 401


def test_change_password_revokes_all_refresh_tokens(client):
    make_user(client)
    first = login(client)
    second = login(client)
    assert _change(client, first).status_code == 200
    for tokens in (first, second):
        r = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
        assert r.status_code == 401


def test_change_password_returns_a_working_token_pair(client):
    make_user(client)
    tokens = login(client)
    time.sleep(1.1)  # an access token records whole seconds
    resp = _change(client, tokens)
    assert resp.status_code == 200
    body = resp.json()
    assert body["access_token"] and body["refresh_token"]

    # the pair from the response works, and the pre-change token does not
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.status_code == 200
    old = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert old.status_code == 401

    rotated = client.post("/auth/refresh", json={"refresh_token": body["refresh_token"]})
    assert rotated.status_code == 200
