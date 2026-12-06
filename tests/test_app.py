from __future__ import annotations

import pytest

from app import create_app


@pytest.fixture()
def client(tmp_path):
    """Provide a Flask test client backed by an isolated SQLite database."""
    db_path = tmp_path / "test.db"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_URL": f"sqlite:///{db_path}",
        }
    )
    with app.test_client() as test_client:
        yield test_client


def test_index(client):
    resp = client.get("/")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["service"] == "devsecops-demo-api"
    assert data["status"] == "running"


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok", "database": "connected"}


def test_items_crud(client):
    resp = client.get("/api/items")
    assert resp.status_code == 200
    assert resp.get_json() == {"items": []}

    created = client.post("/api/items", json={"title": "Activer GitHub Actions"})
    assert created.status_code == 201
    item = created.get_json()
    assert item["id"] == 1
    assert item["title"] == "Activer GitHub Actions"

    listed = client.get("/api/items")
    assert listed.status_code == 200
    assert len(listed.get_json()["items"]) == 1


def test_create_item_validation(client):
    empty = client.post("/api/items", json={"title": "   "})
    assert empty.status_code == 400

    too_long = client.post("/api/items", json={"title": "x" * 121})
    assert too_long.status_code == 400
