"""Every response carries the headers that stop a browser guessing."""
from tests.conftest import login, make_user

EXPECTED = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}


def test_plain_response_carries_the_headers(client):
    resp = client.get("/health")
    for name, value in EXPECTED.items():
        assert resp.headers[name] == value


def test_error_response_carries_the_headers(client):
    resp = client.get("/auth/me")
    assert resp.status_code == 401
    for name, value in EXPECTED.items():
        assert resp.headers[name] == value


def test_token_response_keeps_its_no_store_header(client):
    make_user(client)
    tokens = login(client)
    resp = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-content-type-options"] == "nosniff"
