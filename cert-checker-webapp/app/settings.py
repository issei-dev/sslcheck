from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _csv(name: str) -> tuple[str, ...]:
    return tuple(value.strip().lower() for value in os.getenv(name, "").split(",") if value.strip())


@dataclass(frozen=True)
class Settings:
    app_env: str = os.getenv("APP_ENV", "development").strip().lower()
    auth_mode: str = os.getenv("AUTH_MODE", "development").strip().lower()
    auth_header: str = os.getenv("AUTH_HEADER", "X-Authenticated-User").strip()
    auth_email_header: str = os.getenv("AUTH_EMAIL_HEADER", "X-Authenticated-Email").strip()
    auth_groups_header: str = os.getenv("AUTH_GROUPS_HEADER", "X-Authenticated-Groups").strip()
    allowed_groups: tuple[str, ...] = _csv("ALLOWED_GROUPS")
    trusted_proxy_ips: tuple[str, ...] = _csv("TRUSTED_PROXY_IPS")
    public_origin: str = os.getenv("PUBLIC_ORIGIN", "").strip().lower().rstrip("/")
    allowed_origins: tuple[str, ...] = _csv("ALLOWED_ORIGINS")
    allowed_target_domains: tuple[str, ...] = _csv("ALLOWED_TARGET_DOMAINS")
    allow_private_targets: bool = _bool("ALLOW_PRIVATE_TARGETS", False)
    max_urls: int = min(max(int(os.getenv("MAX_URLS", "100")), 1), 500)
    max_workers: int = min(max(int(os.getenv("MAX_WORKERS", "10")), 1), 50)
    connect_timeout: float = min(max(float(os.getenv("CONNECT_TIMEOUT_SECONDS", "7")), 1), 30)
    rate_limit_requests: int = min(max(int(os.getenv("RATE_LIMIT_REQUESTS", "10")), 1), 1000)
    rate_limit_window: int = min(max(int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")), 1), 3600)

    def validate(self) -> None:
        if self.auth_mode not in {"development", "proxy"}:
            raise RuntimeError("AUTH_MODE must be 'development' or 'proxy'.")
        if self.app_env == "production" and self.auth_mode == "development":
            raise RuntimeError("AUTH_MODE=development is prohibited when APP_ENV=production.")
        if self.auth_mode == "proxy" and not self.trusted_proxy_ips:
            raise RuntimeError("TRUSTED_PROXY_IPS is required when AUTH_MODE=proxy.")
        for origin in (self.public_origin, *self.allowed_origins):
            if not origin:
                continue
            parsed = urlsplit(origin)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.netloc
                or parsed.username
                or parsed.password
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
                or "*" in origin
            ):
                raise RuntimeError(
                    "PUBLIC_ORIGIN and ALLOWED_ORIGINS must contain exact origins "
                    "such as https://service.onrender.com (no path or wildcard)."
                )


settings = Settings()