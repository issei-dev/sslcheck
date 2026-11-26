from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, status

from .settings import Settings


@dataclass(frozen=True)
class Target:
    input_url: str
    host: str
    port: int
    addresses: tuple[str, ...]


def _is_permitted_ip(value: str, allow_private: bool) -> bool:
    ip = ipaddress.ip_address(value)
    if allow_private:
        return not (ip.is_unspecified or ip.is_multicast)
    return ip.is_global


def _domain_allowed(host: str, allowed_domains: tuple[str, ...]) -> bool:
    if not allowed_domains:
        return True
    host = host.rstrip(".").lower()
    return any(host == domain or host.endswith("." + domain) for domain in allowed_domains)


def resolve_target(raw_value: str, config: Settings) -> Target:
    raw = raw_value.strip()
    if not raw:
        raise ValueError("空の行です")
    parsed = urlsplit(raw if "://" in raw else f"https://{raw}")
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("http または https のURLを入力してください")
    if parsed.username or parsed.password:
        raise ValueError("ユーザー情報を含むURLには対応していません")
    if not parsed.hostname:
        raise ValueError("ホスト名を取得できません")
    try:
        host = parsed.hostname.encode("idna").decode("ascii").rstrip(".").lower()
        port = parsed.port or 443
    except (UnicodeError, ValueError) as exc:
        raise ValueError("ホスト名またはポート番号が不正です") from exc
    if not 1 <= port <= 65535:
        raise ValueError("ポート番号は1～65535で指定してください")
    if not _domain_allowed(host, config.allowed_target_domains):
        raise ValueError("許可された対象ドメインではありません")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("DNSでホスト名を解決できません") from exc
    addresses = tuple(dict.fromkeys(info[4][0] for info in infos))
    if not addresses:
        raise ValueError("接続先IPアドレスを取得できません")
    if any(not _is_permitted_ip(value, config.allow_private_targets) for value in addresses):
        raise ValueError("プライベート、ローカル、予約済みIPアドレスへの接続は禁止されています")
    return Target(input_url=raw, host=host, port=port, addresses=addresses)


def client_identity(request: Request, config: Settings) -> str:
    if config.auth_mode == "development":
        return "local-development-user"
    peer = request.client.host if request.client else ""
    try:
        peer_ip = ipaddress.ip_address(peer)
        trusted = any(peer_ip in ipaddress.ip_network(value, strict=False) for value in config.trusted_proxy_ips)
    except ValueError:
        trusted = False
    if not trusted:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="認証プロキシを経由してください")
    user = request.headers.get(config.auth_header, "").strip()
    email = request.headers.get(config.auth_email_header, "").strip()
    if not user and not email:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="認証情報がありません")
    if config.allowed_groups:
        groups = {
            value.strip().lower()
            for value in request.headers.get(config.auth_groups_header, "").split(",")
            if value.strip()
        }
        if groups.isdisjoint(config.allowed_groups):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="利用許可グループに所属していません")
    return email or user


def enforce_same_origin(request: Request, config: Settings) -> None:
    origin = request.headers.get("origin")
    if not origin:
        return
    # Behind Render and similar TLS-terminating reverse proxies, request.url.scheme
    # can be http even though the browser's Origin is https. Compare the browser
    # Origin with an explicit externally visible origin instead of trusting
    # client-controlled Forwarded/X-Forwarded-* headers.
    supplied_origin = origin.strip().lower().rstrip("/")
    allowed = {value.rstrip("/") for value in config.allowed_origins}
    if config.public_origin:
        allowed.add(config.public_origin)
    else:
        # Safe local/direct-host fallback. Proxy deployments should set
        # PUBLIC_ORIGIN explicitly.
        allowed.add(f"{request.url.scheme}://{request.url.netloc}".lower().rstrip("/"))
    if supplied_origin not in allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="許可されていないOriginです")


class RateLimiter:
    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self.entries: dict[str, deque[float]] = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        with self.lock:
            bucket = self.entries[key]
            while bucket and now - bucket[0] >= self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="実行回数が上限に達しました。しばらく待って再実行してください")
            bucket.append(now)