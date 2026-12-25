"""Responses that carry tokens or user data must not be cached."""
from tests.conftest import login, make_user


def test_login_response_is_not_cacheable(client):
    make_user(client)
    resp = client.post("/auth/login", json={"email": "user@example.com", "password": "strongpass123"})
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"


def test_user_data_is_not_cacheable(client):
    make_user(client)
    tokens = login(client)
    resp = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"


def test_health_check_keeps_default_caching(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert "no-store" not in resp.headers.get("cache-control", "")


def test_a_401_says_how_to_authenticate(client):
    # RFC 7235: a 401 carries the challenge, which is how a client knows to
    # refresh the token instead of treating it as "forbidden".
    make_user(client)
    no_token = client.get("/auth/me")
    assert no_token.status_code == 401
    assert no_token.headers["www-authenticate"] == "Bearer"

    bad = client.get("/auth/me", headers={"Authorization": "Bearer not-a-token"})
    assert bad.status_code == 401
    assert bad.headers["www-authenticate"] == "Bearer"
