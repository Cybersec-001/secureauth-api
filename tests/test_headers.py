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
