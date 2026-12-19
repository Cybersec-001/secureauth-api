"""Email addresses are matched case-insensitively, so one address is one account."""
import pytest

from .conftest import client  # noqa: F401


def test_register_stores_the_address_lowercase(client):
    resp = client.post("/auth/register", json={"email": "  Mixed.Case@Example.com ", "password": "hunter2-hunter2"})
    assert resp.status_code == 201
    assert resp.json()["email"] == "mixed.case@example.com"


def test_same_address_in_other_case_is_a_duplicate(client):
    assert client.post("/auth/register", json={"email": "mixed.case@example.com", "password": "hunter2-hunter2"}).status_code == 201
    again = client.post("/auth/register", json={"email": "MIXED.CASE@example.com", "password": "hunter2-hunter2"})
    assert again.status_code == 409


def test_login_accepts_any_case_of_the_registered_address(client):
    client.post("/auth/register", json={"email": "Person@Example.com", "password": "hunter2-hunter2"})
    for typed in ("Person@Example.com", "person@example.com", "PERSON@EXAMPLE.COM"):
        resp = client.post("/auth/login", json={"email": typed, "password": "hunter2-hunter2"})
        assert resp.status_code == 200, typed
        assert "access_token" in resp.json()
