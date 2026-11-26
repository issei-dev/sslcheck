from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .checker import check_target
from .security import RateLimiter, client_identity, enforce_same_origin, resolve_target
from .settings import settings

settings.validate()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("cert-checker")

STATIC = Path(__file__).resolve().parent / "static"
app = FastAPI(title="社内SSL/TLS証明書 一括チェッカー", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
limiter = RateLimiter(settings.rate_limit_requests, settings.rate_limit_window)


class CheckRequest(BaseModel):
    urls: list[str] = Field(min_length=1)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/healthz")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
def ready() -> dict[str, str]:
    return {"status": "ready"}


@app.get("/", include_in_schema=False)
def index(request: Request) -> FileResponse:
    client_identity(request, settings)
    return FileResponse(STATIC / "index.html")


@app.get("/api/session")
def session(request: Request) -> dict[str, Any]:
    user = client_identity(request, settings)
    return {"user": user, "max_urls": settings.max_urls, "auth_mode": settings.auth_mode}


@app.post("/api/check")
def check(request: Request, payload: CheckRequest) -> JSONResponse:
    user = client_identity(request, settings)
    enforce_same_origin(request, settings)
    limiter.check(user)
    values = [value.strip() for value in payload.urls if value.strip()]
    if not values:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="URLを1件以上入力してください")
    if len(values) > settings.max_urls:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=f"URLは最大{settings.max_urls}件です")
    if any(len(value) > 2048 for value in values):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="1件のURLは2048文字以内にしてください")

    results: list[dict[str, Any] | None] = [None] * len(values)
    valid: list[tuple[int, Any]] = []
    for index, value in enumerate(values):
        try:
            valid.append((index, resolve_target(value, settings)))
        except ValueError as exc:
            results[index] = {"input_url": value, "host": "", "port": None, "connected": False, "status": "入力エラー", "status_level": "error", "error": str(exc), "elapsed_ms": 0}

    with ThreadPoolExecutor(max_workers=min(settings.max_workers, max(1, len(valid)))) as executor:
        futures = {executor.submit(check_target, target, settings.connect_timeout): index for index, target in valid}
        for future in as_completed(futures):
            results[futures[future]] = future.result()

    output = [result for result in results if result is not None]
    logger.info("certificate_check user=%s count=%d ok=%d", user, len(output), sum(item["status_level"] == "ok" for item in output))
    return JSONResponse({"results": output, "count": len(output)})