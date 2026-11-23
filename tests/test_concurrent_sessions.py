"""Concurrent sessions: revoking one refresh token leaves the user's other sessions usable."""
from tests.conftest import login, make_user


def _auth(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def test_revoking_one_session_leaves_the_other_session_active(client):
    make_user(client)
    first = login(client)
    second = login(client)
    assert first["refresh_token"] != second["refresh_token"]

    assert client.post("/auth/logout", json={"refresh_token": first["refresh_token"]}).status_code == 200

    # The logged-out session's refresh token is dead.
    assert client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]}).status_code == 401

    # The second session still rotates, and the rotated pair works.
    rotated = client.post("/auth/refresh", json={"refresh_token": second["refresh_token"]})
    assert rotated.status_code == 200, rotated.text
    assert rotated.json()["refresh_token"] != second["refresh_token"]
    me = client.get("/auth/me", headers=_auth(rotated.json()))
    assert me.status_code == 200
    assert me.json()["email"] == "user@example.com"
