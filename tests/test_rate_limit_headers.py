"""A 429 from the limiter says how long the window lasts."""
import pytest

from app.main import rate_limit_wait_seconds


def test_retry_after_is_the_window_in_seconds(client):
    body = {"email": "nobody@example.com", "password": "strongpass123"}
    for _ in range(5):
        client.post("/auth/login", json=body)
    limited = client.post("/auth/login", json=body)
    assert limited.status_code == 429
    # The body stays as it was; the header is the new part.
    assert limited.json() == {"detail": "Rate limit exceeded. Try again later."}
    assert limited.headers["Retry-After"] == "60"


def test_register_limit_also_carries_the_header(client):
    for i in range(5):
        client.post("/auth/register", json={"email": f"u{i}@example.com", "password": "strongpass123"})
    limited = client.post("/auth/register", json={"email": "u9@example.com", "password": "strongpass123"})
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "60"


@pytest.mark.parametrize("detail,expected", [
    ("5 per 1 minute", 60),
    ("10 per 2 minutes", 120),
    ("3 per 1 hour", 3600),
    ("100 per 1 second", 1),
    ("5/minute", None),
    ("", None),
])
def test_window_parsing(detail, expected):
    assert rate_limit_wait_seconds(detail) == expected
