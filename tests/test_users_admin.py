"""Tests for the admin-only /users endpoints (list and role updates)."""
from tests.conftest import login, make_admin, make_user


def _auth(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _admin_auth(client):
    return _auth(login(client, email="admin@example.com"))


def test_admin_lists_users(client):
    make_admin(client)
    make_user(client, email="second@example.com")
    r = client.get("/users", headers=_admin_auth(client))
    assert r.status_code == 200
    emails = [u["email"] for u in r.json()]
    assert emails == ["admin@example.com", "second@example.com"]
    assert all(set(u) == {"id", "email", "role", "is_active"} for u in r.json())


def test_list_users_forbidden_for_non_admin(client):
    make_user(client)
    r = client.get("/users", headers=_auth(login(client)))
    assert r.status_code == 403


def test_list_users_requires_auth(client):
    make_admin(client)
    assert client.get("/users").status_code == 401


def test_update_role_unknown_user_404(client):
    make_admin(client)
    r = client.patch("/users/9999/role", json={"role": "admin"},
                     headers=_admin_auth(client))
    assert r.status_code == 404


def test_update_role_rejects_invalid_role(client):
    make_admin(client)
    target = make_user(client, email="second@example.com")
    r = client.patch(f"/users/{target['id']}/role", json={"role": "superuser"},
                     headers=_admin_auth(client))
    assert r.status_code == 422


def test_promote_to_admin_grants_access(client):
    make_admin(client)
    target = make_user(client, email="second@example.com")
    r = client.patch(f"/users/{target['id']}/role", json={"role": "admin"},
                     headers=_admin_auth(client))
    assert r.status_code == 200
    assert r.json()["role"] == "admin"
    promoted = login(client, email="second@example.com")
    assert client.get("/users", headers=_auth(promoted)).status_code == 200


def _me(client, tokens):
    return client.get("/auth/me", headers=_auth(tokens)).json()


def test_demoting_the_last_admin_is_refused(client):
    make_admin(client)
    me = login(client, email="admin@example.com")
    r = client.patch(f"/users/{_me(client, me)['id']}/role", json={"role": "user"},
                     headers=_auth(me))
    assert r.status_code == 409
    # still an admin, so the service is not locked out
    assert client.get("/users", headers=_auth(me)).status_code == 200


def test_demotion_is_allowed_when_another_admin_exists(client):
    make_admin(client)
    make_admin(client, email="second-admin@example.com")
    me = login(client, email="admin@example.com")
    r = client.patch(f"/users/{_me(client, me)['id']}/role", json={"role": "user"},
                     headers=_auth(me))
    assert r.status_code == 200
    assert r.json()["role"] == "user"


def test_list_users_keeps_a_stable_order(client):
    # Without ORDER BY the database is free to return rows in any order.
    make_admin(client)
    for email in ["zeta@example.com", "alpha@example.com", "mike@example.com"]:
        make_user(client, email=email)
    first = [u["email"] for u in client.get("/users", headers=_admin_auth(client)).json()]
    second = [u["email"] for u in client.get("/users", headers=_admin_auth(client)).json()]
    assert first == ["admin@example.com", "zeta@example.com", "alpha@example.com", "mike@example.com"]
    assert first == second


def test_user_list_is_paged(client):
    make_admin(client)
    for i in range(4):
        make_user(client, email=f"paged{i}@example.com")
    headers = _admin_auth(client)

    first = client.get("/users", params={"limit": 2}, headers=headers)
    assert first.status_code == 200
    assert [u["email"] for u in first.json()] == ["admin@example.com", "paged0@example.com"]

    second = client.get("/users", params={"limit": 2, "offset": 2}, headers=headers)
    assert [u["email"] for u in second.json()] == ["paged1@example.com", "paged2@example.com"]

    # an oversized page is rejected rather than silently capped
    assert client.get("/users", params={"limit": 501}, headers=headers).status_code == 422
    assert client.get("/users", params={"offset": -1}, headers=headers).status_code == 422


def test_an_inactive_admin_can_be_demoted(client):
    # The guard protects the last *active* admin. An inactive admin is not one
    # of them, so demoting one must not be refused.
    from app.database import SessionLocal
    from app.models import User

    make_admin(client)
    target = make_user(client, email="dormant@example.com")
    headers = _admin_auth(client)
    assert client.patch(f"/users/{target['id']}/role", json={"role": "admin"},
                        headers=headers).status_code == 200

    db = SessionLocal()
    db.query(User).filter(User.id == target["id"]).update({"is_active": False})
    db.commit()
    db.close()

    r = client.patch(f"/users/{target['id']}/role", json={"role": "user"}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["role"] == "user"
