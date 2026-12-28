"""Repeated wrong passwords lock the account, whatever address they come from."""
import time

from app import auth
from app.ratelimit import limiter

from tests.conftest import client, login, make_user  # noqa: F401

PW = "strongpass123"


def _attempt(client, password):
    # the per-IP limiter would otherwise answer first and hide the per-account rule
    limiter.reset()
    return client.post("/auth/login", json={"email": "user@example.com", "password": password})


def test_five_wrong_passwords_lock_the_account(client):
    make_user(client)
    for _ in range(auth.LOGIN_MAX_FAILURES):
        assert _attempt(client, "wrong-password-1").status_code == 401
    locked = _attempt(client, PW)
    assert locked.status_code == 429
    assert "Too many failed attempts" in locked.json()["detail"]


def test_a_good_password_clears_the_counter(client):
    make_user(client)
    for _ in range(auth.LOGIN_MAX_FAILURES - 1):
        _attempt(client, "wrong-password-1")
    assert _attempt(client, PW).status_code == 200
    assert auth._login_failures == {}
    # the next wrong guess starts again from one
    assert _attempt(client, "wrong-password-1").status_code == 401


def test_the_lock_lifts_after_the_window(client):
    make_user(client)
    for _ in range(auth.LOGIN_MAX_FAILURES):
        _attempt(client, "wrong-password-1")
    assert _attempt(client, PW).status_code == 429
    # pretend the window passed
    count, until, seen = auth._login_failures["user@example.com"]
    auth._login_failures["user@example.com"] = (count, time.time() - 1, seen)
    assert _attempt(client, PW).status_code == 200


def test_the_lockout_says_how_long_to_wait(client):
    # A 429 without Retry-After leaves the client guessing.
    for _ in range(5):
        _attempt(client, "wrong-password")
    locked = _attempt(client, PW)
    assert locked.status_code == 429
    header = locked.headers.get("retry-after")
    assert header is not None and 0 < int(header) <= 300
    assert "seconds" in locked.json()["detail"]
