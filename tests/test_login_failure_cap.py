"""The per-account failure table stays bounded when attempts keep coming."""
import time

from app import auth


def fill(entries):
    auth._login_failures.clear()
    auth._login_failures.update(entries)


def test_a_burst_of_new_addresses_does_not_grow_the_table():
    now = time.time()
    fill({f"user{i}@example.com": (1, 0.0, now - i / 1000) for i in range(auth.LOGIN_MAX_TRACKED)})
    auth._record_login_failure("newcomer@example.com")
    assert len(auth._login_failures) == auth.LOGIN_MAX_TRACKED
    assert "newcomer@example.com" in auth._login_failures
    # the least recently tried address made way, the recent ones are untouched
    assert f"user{auth.LOGIN_MAX_TRACKED - 1}@example.com" not in auth._login_failures
    assert "user0@example.com" in auth._login_failures


def test_an_unlocked_address_goes_before_a_locked_one():
    now = time.time()
    entries = {f"user{i}@example.com": (1, 0.0, now - i / 1000) for i in range(auth.LOGIN_MAX_TRACKED - 1)}
    entries["locked@example.com"] = (0, now + auth.LOGIN_LOCKOUT_SECONDS, now)
    fill(entries)
    auth._record_login_failure("newcomer@example.com")
    assert "locked@example.com" in auth._login_failures
    assert len(auth._login_failures) == auth.LOGIN_MAX_TRACKED


def test_a_locked_address_is_dropped_only_when_nothing_else_is_left():
    now = time.time()
    fill({f"locked{i}@example.com": (0, now + 10 + i, now) for i in range(auth.LOGIN_MAX_TRACKED)})
    auth._record_login_failure("newcomer@example.com")
    assert len(auth._login_failures) == auth.LOGIN_MAX_TRACKED
    assert "newcomer@example.com" in auth._login_failures
    assert "locked0@example.com" not in auth._login_failures
    assert "locked1@example.com" in auth._login_failures


def test_a_repeat_attempt_does_not_evict_anybody():
    now = time.time()
    fill({f"user{i}@example.com": (1, 0.0, now - i / 1000) for i in range(auth.LOGIN_MAX_TRACKED)})
    auth._record_login_failure("user0@example.com")
    assert len(auth._login_failures) == auth.LOGIN_MAX_TRACKED
    assert auth._login_failures["user0@example.com"][0] == 2
