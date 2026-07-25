from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


def test_statistics_endpoint_returns_expected_shape():
    resp = client.get("/statistics")
    assert resp.status_code == 200
    body = resp.json()
    assert "total_sessions" in body
    assert "total_alerts" in body
    assert "sessions_by_service" in body


def test_sessions_endpoint_accepts_filters():
    resp = client.get("/sessions", params={"service": "ssh", "limit": 5})
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_alerts_endpoint_returns_list():
    resp = client.get("/alerts")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_mitre_endpoint_returns_list():
    resp = client.get("/mitre")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_export_json_default():
    resp = client.get("/export")
    assert resp.status_code == 200


def test_export_csv():
    resp = client.get("/export", params={"format": "csv"})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/csv")


def test_export_stix_bundle_shape():
    resp = client.get("/export", params={"format": "stix"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["type"] == "bundle"
    assert "objects" in body


def test_export_rejects_invalid_format():
    resp = client.get("/export", params={"format": "not-a-real-format"})
    assert resp.status_code == 422  # FastAPI query validation


def test_swagger_docs_available():
    resp = client.get("/docs")
    assert resp.status_code == 200
