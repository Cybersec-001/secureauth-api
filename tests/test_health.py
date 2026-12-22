"""The health check must notice a database it cannot reach."""
from fastapi.testclient import TestClient

from app.database import engine
from app.main import create_app

from tests.conftest import client  # noqa: F401


def test_health_reports_the_database(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "database": "ok"}


def test_health_fails_when_the_database_is_unreachable(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("connection refused")

    app_under_test = create_app()  # create_app itself opens the database
    monkeypatch.setattr(engine, "connect", boom)
    with TestClient(app_under_test) as c:
        resp = c.get("/health")
    assert resp.status_code == 503
    assert resp.json()["status"] == "unavailable"
    assert "connection refused" not in resp.text  # the reason stays out of the response
