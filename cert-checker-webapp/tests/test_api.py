from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_health_and_security_headers():
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_session_in_development_mode():
    response = client.get("/api/session")
    assert response.status_code == 200
    assert response.json()["user"] == "local-development-user"


def test_check_rejects_too_many_urls():
    response = client.post("/api/check", json={"urls": [f"host-{index}.example.com" for index in range(101)]})
    assert response.status_code == 422


def test_cross_origin_post_is_rejected():
    response = client.post(
        "/api/check",
        json={"urls": ["example.com"]},
        headers={"Origin": "https://attacker.example"},
    )
    assert response.status_code == 403


def test_configured_public_origin_is_accepted(monkeypatch):
    from dataclasses import replace
    from app import main

    monkeypatch.setattr(main, "settings", replace(main.settings, public_origin="https://cert-checker-demo.onrender.com"))
    response = client.post(
        "/api/check",
        json={"urls": ["ftp://invalid.example"]},
        headers={"Origin": "https://cert-checker-demo.onrender.com"},
    )
    assert response.status_code == 200
    assert response.json()["results"][0]["status"] == "入力エラー"