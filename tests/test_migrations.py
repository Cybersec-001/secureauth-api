"""Upgrades for a database created before the email-case and rotated changes.

These build a throwaway SQLite file with the pre-change schema, so they prove
the upgrade path without touching any real database.
"""
import sqlite3

import pytest
from sqlalchemy import create_engine, text

from app.database import SessionLocal, engine
from app.migrate import (MigrationError, add_password_changed_column, add_rotated_column,
                         normalize_emails, run_migrations)
from app.models import User
from app.security import hash_password

from tests.conftest import client, login  # noqa: F401

LEGACY_SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    hashed_password VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL,
    is_active BOOLEAN NOT NULL,
    created_at DATETIME NOT NULL
);
CREATE TABLE refresh_tokens (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at DATETIME NOT NULL,
    revoked BOOLEAN NOT NULL,
    created_at DATETIME NOT NULL
);
"""

PW = "long-enough-password"


@pytest.fixture()
def legacy_db(tmp_path):
    path = tmp_path / "legacy.db"
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_SCHEMA)
    conn.commit()
    conn.close()
    return create_engine(f"sqlite:///{path}")


def insert_user(engine, email, password=PW):
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO users (email, hashed_password, role, is_active, created_at) "
                 "VALUES (:email, :pw, 'user', 1, '2026-01-01 00:00:00')"),
            {"email": email, "pw": hash_password(password)},
        )


def test_password_changed_column_is_added_once(legacy_db):
    assert add_password_changed_column(legacy_db) is True
    assert add_password_changed_column(legacy_db) is False
    with legacy_db.begin() as conn:
        conn.execute(text("INSERT INTO users (email, hashed_password, role, is_active, created_at) "
                          "VALUES ('old@example.com', 'x', 'user', 1, '2026-01-01 00:00:00')"))
        value = conn.execute(text("SELECT password_changed_at FROM users WHERE email = 'old@example.com'")).scalar()
    assert value is None  # existing accounts keep their current tokens


def test_rotated_column_is_added_once(legacy_db):
    assert add_rotated_column(legacy_db) is True
    assert add_rotated_column(legacy_db) is False  # idempotent
    with legacy_db.begin() as conn:
        conn.execute(text("INSERT INTO refresh_tokens (user_id, token_hash, expires_at, revoked, created_at) "
                          "VALUES (1, 'hash-1', '2030-01-01 00:00:00', 0, '2026-01-01 00:00:00')"))
        rotated = conn.execute(text("SELECT rotated FROM refresh_tokens WHERE token_hash = 'hash-1'")).scalar()
    assert rotated in (0, False)  # pre-existing rows start as "not rotated"


def test_legacy_mixed_case_email_still_logs_in_after_the_upgrade(client):
    # a row written by the old code, in mixed case
    db = SessionLocal()
    try:
        db.add(User(email="Legacy.User@Example.com", hashed_password=hash_password(PW)))
        db.commit()
    finally:
        db.close()

    # this is the lock-out the change introduced: the stored address no longer matches
    assert client.post("/auth/login", json={"email": "legacy.user@example.com", "password": PW}).status_code == 401

    assert normalize_emails(engine) == 1

    assert client.post("/auth/login", json={"email": "legacy.user@example.com", "password": PW}).status_code == 200


def test_colliding_legacy_rows_stop_the_migration(legacy_db):
    insert_user(legacy_db, "Person@Example.com")
    insert_user(legacy_db, "person@example.com ")
    with pytest.raises(MigrationError):
        normalize_emails(legacy_db)
    with legacy_db.begin() as conn:
        emails = [r.email for r in conn.execute(text("SELECT email FROM users ORDER BY id"))]
    assert emails == ["Person@Example.com", "person@example.com "]  # nothing was rewritten


def test_upgrade_is_a_no_op_on_an_already_current_database(client):
    result = run_migrations(engine)
    assert result["rotated_column_added"] is False
    assert result["password_changed_column_added"] is False
    assert result["emails_normalized"] == 0
