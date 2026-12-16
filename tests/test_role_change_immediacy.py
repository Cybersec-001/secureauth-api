"""Role changes are read from the database on every request, so they apply immediately."""
from tests.conftest import login, make_admin


def _auth(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def test_demotion_takes_effect_on_the_very_next_request(client):
    make_admin(client, email="admin@example.com")
    make_admin(client, email="backup-admin@example.com")  # the last active admin cannot be demoted
    tokens = login(client, email="admin@example.com")
    users = client.get("/users", headers=_auth(tokens)).json()
    admin_id = [u for u in users if u["email"] == "admin@example.com"][0]["id"]

    demoted = client.patch(f"/users/{admin_id}/role", headers=_auth(tokens), json={"role": "user"})
    assert demoted.status_code == 200
    assert demoted.json()["role"] == "user"

    # The same access token no longer passes the admin check.
    assert client.get("/users", headers=_auth(tokens)).status_code == 403
