from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.security import RateLimiter, client_identity, enforce_same_origin, resolve_target
from app.settings import Settings


def config(**kwargs):
    values = {"app_env": "development", "auth_mode": "development"}
    values.update(kwargs)
    return Settings(**values)


def test_public_target_is_accepted(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("93.184.216.34", 443))])
    target = resolve_target("https://example.com/path", config())
    assert target.host == "example.com"
    assert target.port == 443
    assert target.addresses == ("93.184.216.34",)


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.8", "169.254.169.254", "::1"])
def test_private_and_metadata_targets_are_rejected(monkeypatch, address):
    monkeypatch.setattr("socket.getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", (address, 443))])
    with pytest.raises(ValueError, match="禁止"):
        resolve_target("https://example.com", config())


def test_domain_allowlist(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("93.184.216.34", 443))])
    with pytest.raises(ValueError, match="許可"):
        resolve_target("https://example.net", config(allowed_target_domains=("example.com",)))


def test_proxy_identity_requires_trusted_peer_and_group():
    request = SimpleNamespace(
        client=SimpleNamespace(host="10.0.0.8"),
        headers={"X-Authenticated-Email": "user@example.com", "X-Authenticated-Groups": "cert-users"},
    )
    cfg = config(auth_mode="proxy", trusted_proxy_ips=("10.0.0.0/24",), allowed_groups=("cert-users",))
    assert client_identity(request, cfg) == "user@example.com"
    request.client.host = "203.0.113.10"
    with pytest.raises(HTTPException) as exc:
        client_identity(request, cfg)
    assert exc.value.status_code == 401


def test_rate_limiter_rejects_excess_requests():
    limiter = RateLimiter(1, 60)
    limiter.check("user")
    with pytest.raises(HTTPException) as exc:
        limiter.check("user")
    assert exc.value.status_code == 429


def test_public_origin_accepts_render_https_behind_http_proxy():
    request = SimpleNamespace(
        headers={"origin": "https://cert-checker-demo.onrender.com"},
        url=SimpleNamespace(scheme="http", netloc="cert-checker-demo.onrender.com"),
    )
    cfg = config(public_origin="https://cert-checker-demo.onrender.com")
    enforce_same_origin(request, cfg)


def test_public_origin_rejects_different_render_service():
    request = SimpleNamespace(
        headers={"origin": "https://attacker.onrender.com"},
        url=SimpleNamespace(scheme="http", netloc="cert-checker-demo.onrender.com"),
    )
    cfg = config(public_origin="https://cert-checker-demo.onrender.com")
    with pytest.raises(HTTPException) as exc:
        enforce_same_origin(request, cfg)
    assert exc.value.status_code == 403


def test_origin_comparison_tolerates_one_trailing_slash():
    request = SimpleNamespace(
        headers={"origin": "https://cert-checker-demo.onrender.com/"},
        url=SimpleNamespace(scheme="http", netloc="internal:8000"),
    )
    cfg = config(public_origin="https://cert-checker-demo.onrender.com")
    enforce_same_origin(request, cfg)


def test_origin_setting_rejects_wildcard_and_path():
    with pytest.raises(RuntimeError, match="exact origins"):
        config(public_origin="https://*.onrender.com").validate()
    with pytest.raises(RuntimeError, match="exact origins"):
        config(public_origin="https://service.onrender.com/path").validate()