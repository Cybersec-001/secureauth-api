"""HSTS is sent over TLS only, including behind a TLS-terminating proxy."""
from fastapi.testclient import TestClient

from app.main import HSTS_VALUE

HEADER = "strict-transport-security"


def test_an_https_request_gets_hsts(client):
    with TestClient(client.app, base_url="https://testserver") as https_client:
        resp = https_client.get("/health")
    assert resp.status_code == 200
    assert resp.headers[HEADER] == HSTS_VALUE
    assert "max-age=31536000" in resp.headers[HEADER]


def test_a_proxied_https_request_gets_hsts(client):
    # The app itself sees http because the proxy in front of it holds the TLS.
    resp = client.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert resp.headers[HEADER] == HSTS_VALUE


def test_a_plain_http_request_does_not_get_hsts(client):
    # Pinning http://localhost to https for a year would break local development.
    resp = client.get("/health")
    assert HEADER not in resp.headers


def test_a_forwarded_http_scheme_does_not_get_hsts(client):
    resp = client.get("/health", headers={"X-Forwarded-Proto": "http"})
    assert HEADER not in resp.headers


def test_an_error_over_https_still_gets_hsts(client):
    with TestClient(client.app, base_url="https://testserver") as https_client:
        resp = https_client.get("/auth/me")
    assert resp.status_code == 401
    assert resp.headers[HEADER] == HSTS_VALUE
