from datetime import datetime

from app.database import SessionLocal
from app.models import RefreshToken, User

from tests.conftest import login, make_user


def _set_refresh_expiry(email, when):
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).one()
        token = db.query(RefreshToken).filter(RefreshToken.user_id == user.id).one()
        token.expires_at = when
        db.commit()
    finally:
        db.close()


def test_unknown_refresh_token_rejected(client):
    r = client.post("/auth/refresh", json={"refresh_token": "not-a-real-token"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Unknown refresh token"


def test_expired_refresh_token_rejected(client):
    make_user(client)
    tokens = login(client)
    _set_refresh_expiry("user@example.com", datetime(2020, 1, 1))
    r = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401
    assert "expired" in r.json()["detail"].lower()


def test_deactivated_user_cannot_refresh(client):
    make_user(client)
    tokens = login(client)
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        user.is_active = False
        db.commit()
    finally:
        db.close()
    r = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401
    assert "deactivated" in r.json()["detail"].lower()


def test_logout_with_unknown_token_is_a_no_op(client):
    r = client.post("/auth/logout", json={"refresh_token": "never-issued"})
    assert r.status_code == 200
    assert r.json()["detail"] == "Logged out"

def test_expired_tokens_are_pruned_when_a_new_pair_is_issued(client):
    make_user(client, email="prune@example.com")
    login(client, email="prune@example.com")
    _set_refresh_expiry("prune@example.com", datetime(2020, 1, 1, 0, 0, 0))
    login(client, email="prune@example.com")
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == "prune@example.com").one()
        rows = db.query(RefreshToken).filter(RefreshToken.user_id == user.id).all()
    finally:
        db.close()
    assert len(rows) == 1  # the stale row is gone, only the fresh one is left
    assert rows[0].expires_at > datetime(2020, 1, 1)


def test_replaying_a_used_refresh_token_ends_every_session(client):
    make_user(client, email="reuse@example.com")
    first = login(client, email="reuse@example.com")
    second = login(client, email="reuse@example.com")
    rotated = client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert rotated.status_code == 200

    replay = client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert replay.status_code == 401

    # the replay is treated as a leak: the other session and the rotated pair die too
    assert client.post("/auth/refresh", json={"refresh_token": second["refresh_token"]}).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": rotated.json()["refresh_token"]}).status_code == 401


def test_refresh_is_rate_limited(client):
    make_user(client, email="throttle@example.com")
    tokens = login(client, email="throttle@example.com")
    # the first refresh rotates the token, the rest are refused for their token value
    codes = [client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code
             for _ in range(11)]
    assert 429 in codes
    assert codes[-1] == 429


def test_an_expired_refresh_token_is_dropped(client):
    # It can never be used again, so the row should not outlive its expiry.
    make_user(client)
    tokens = login(client)
    _set_refresh_expiry("user@example.com", datetime(2020, 1, 1))
    r = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401
    db = SessionLocal()
    try:
        assert db.query(RefreshToken).count() == 0
    finally:
        db.close()
