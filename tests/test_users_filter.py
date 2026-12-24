"""Admin user list: filter by role and search by part of the address."""
from tests.conftest import login, make_admin, make_user


def _admin_headers(client):
    return {"Authorization": f"Bearer {login(client, email='admin@example.com')['access_token']}"}


def test_filter_by_role(client):
    make_admin(client)
    make_user(client, email="plain@example.com")
    headers = _admin_headers(client)

    admins = client.get("/users", params={"role": "admin"}, headers=headers)
    assert [u["email"] for u in admins.json()] == ["admin@example.com"]

    users = client.get("/users", params={"role": "user"}, headers=headers)
    assert [u["email"] for u in users.json()] == ["plain@example.com"]


def test_search_is_a_case_insensitive_substring(client):
    make_admin(client)
    make_user(client, email="alice.smith@example.com")
    make_user(client, email="bob@other.example")
    headers = _admin_headers(client)

    found = client.get("/users", params={"email": "SMITH@"}, headers=headers)
    assert [u["email"] for u in found.json()] == ["alice.smith@example.com"]

    none = client.get("/users", params={"email": "nobody"}, headers=headers)
    assert none.json() == []


def test_an_unknown_role_is_rejected(client):
    make_admin(client)
    resp = client.get("/users", params={"role": "superuser"}, headers=_admin_headers(client))
    assert resp.status_code == 422


def test_the_total_count_header_ignores_paging(client):
    make_admin(client)
    for i in range(3):
        make_user(client, email=f"counted{i}@example.com")
    headers = _admin_headers(client)

    page = client.get("/users", params={"limit": 2}, headers=headers)
    assert len(page.json()) == 2
    assert page.headers["x-total-count"] == "4"  # admin plus three

    filtered = client.get("/users", params={"email": "counted", "limit": 1}, headers=headers)
    assert len(filtered.json()) == 1
    assert filtered.headers["x-total-count"] == "3"


def test_search_treats_wildcards_as_text(client):
    make_admin(client)
    make_user(client, email="a_b@example.com")
    make_user(client, email="axb@example.com")
    headers = _admin_headers(client)

    # "_" is one character in LIKE, so this used to return both addresses.
    found = client.get("/users", params={"email": "a_b"}, headers=headers)
    assert [u["email"] for u in found.json()] == ["a_b@example.com"]

    # "%" is "anything", so this used to return every account.
    percent = client.get("/users", params={"email": "%"}, headers=headers)
    assert percent.json() == []
