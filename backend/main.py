"""
SigmaForge web API (hardened).

Serves the two-pane frontend and exposes a small REST API to convert Sigma
rules into target SIEM query languages via the pySigma-based engine.

Run:  uvicorn backend.main:app --host 127.0.0.1 --port 8807   (from project root)

Security posture (see SECURITY.md):
  * Input is size-capped (rule + body) to bound the conversion workload.
  * Conversions run under a wall-clock timeout.
  * Untrusted YAML is parsed with yaml.safe_load (no code execution).
  * Errors are sanitized by default (no stack traces / paths leaked).
  * Host header allowlist (localhost by default) blocks DNS-rebinding access.
  * Optional per-IP rate limiting and CORS lockdown via env (config.py).
"""
from __future__ import annotations

import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import config
from .engine import PLATFORMS, ConversionError, convert

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = FastAPI(
    title="SigmaForge",
    description="Sigma -> SIEM query converter",
    version="1.0.0",
    # Disable interactive docs by default; they widen the public surface.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Bounded thread pool used to enforce a per-conversion timeout.
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="convert")

# Simple in-memory fixed-window rate limiter (per worker process).
# For multi-worker/multi-host deployments, front with a shared store or a proxy.
_rate_state: dict[str, list] = defaultdict(lambda: [0.0, 0])  # ip -> [window_start, count]
# Cap distinct tracked IPs so a flood of unique/spoofed X-Forwarded-For values
# cannot grow the dict without bound (memory DoS). Expired windows are purged first.
_RATE_MAX_IPS = 50_000


def _evict_stale_rate_state(now: float) -> None:
    if len(_rate_state) <= _RATE_MAX_IPS:
        return
    cutoff = now - 60
    for ip in [ip for ip, (start, _) in list(_rate_state.items()) if start < cutoff]:
        _rate_state.pop(ip, None)


# ---------------------------------------------------------------------------
# Request model with hard input caps
# ---------------------------------------------------------------------------
class ConvertRequest(BaseModel):
    rule: str = Field(..., description="Sigma rule as YAML text")
    platform: str = Field(..., description="Target platform key (see /api/platforms)")
    table: str | None = Field(None, description="Optional target table for KQL platforms")

    @field_validator("rule")
    @classmethod
    def _rule_size(cls, v: str) -> str:
        if len(v.encode("utf-8")) > config.MAX_RULE_BYTES:
            raise ValueError(
                f"Rule exceeds maximum size of {config.MAX_RULE_BYTES} bytes."
            )
        return v

    @field_validator("table")
    @classmethod
    def _table_size(cls, v: str | None) -> str | None:
        if v is not None and len(v) > config.MAX_TABLE_LEN:
            raise ValueError(f"Table name exceeds {config.MAX_TABLE_LEN} characters.")
        return v


# ---------------------------------------------------------------------------
# Middleware: body size limit, rate limit, security headers
# ---------------------------------------------------------------------------
def _client_ip(request: Request) -> str:
    # When TRUST_PROXY is set we assume EXACTLY ONE trusted reverse proxy in front.
    # That proxy appends the real peer as the RIGHTMOST X-Forwarded-For entry;
    # anything to its left is client-supplied and spoofable. Reading the rightmost
    # value prevents rate-limit bypass / key poisoning via a forged header.
    if config.TRUST_PROXY:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


class BodySizeLimitMiddleware:
    """
    Pure-ASGI request body cap. Enforces the byte ceiling while the body streams
    in, so it also stops `Transfer-Encoding: chunked` bodies that omit
    Content-Length (which a header-only check would miss and buffer unbounded).
    """

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = dict(scope.get("headers") or [])
        cl = headers.get(b"content-length")
        if cl is not None:
            try:
                if int(cl) > self.max_bytes:
                    return await self._reject(send)
            except ValueError:
                return await self._reject(send, 400, "Bad Content-Length.")

        total = 0
        truncated = False

        async def limited_receive():
            nonlocal total, truncated
            message = await receive()
            if not truncated and message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > self.max_bytes:
                    # Cap memory: signal end-of-body now. Downstream JSON/validation
                    # then rejects the (truncated) request instead of buffering more.
                    truncated = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return message

        return await self.app(scope, limited_receive, send)

    async def _reject(self, send, status: int = 413, msg: str = "Request body too large."):
        import json as _json

        body = _json.dumps({"error": msg}).encode()
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        })
        await send({"type": "http.response.body", "body": body})


def _host_allowed(host_header: str | None) -> bool:
    """True if the request's Host header names a host this app answers for."""
    if "*" in config.ALLOWED_HOSTS:
        return True
    if not host_header:
        return False
    host = host_header.strip().lower()
    if host.startswith("["):                 # IPv6 literal: [::1]:8807
        host = host[1:].split("]", 1)[0]
    else:
        host = host.split(":", 1)[0]
    return host in config.ALLOWED_HOSTS


@app.middleware("http")
async def guard(request: Request, call_next):
    # Refuse unknown Host headers (blocks DNS-rebinding access to a local instance).
    if not _host_allowed(request.headers.get("host")):
        return JSONResponse(status_code=400, content={"error": "Invalid Host header."})

    # Per-IP rate limiting for API calls (skip static assets).
    if config.RATE_PER_MIN > 0 and request.url.path.startswith("/api/"):
        ip = _client_ip(request)
        now = time.time()
        _evict_stale_rate_state(now)
        window_start, count = _rate_state[ip]
        if now - window_start >= 60:
            _rate_state[ip] = [now, 1]
        elif count >= config.RATE_PER_MIN:
            retry = int(60 - (now - window_start))
            return JSONResponse(
                status_code=429,
                content={"error": "Rate limit exceeded. Slow down."},
                headers={"Retry-After": str(max(retry, 1))},
            )
        else:
            _rate_state[ip][1] = count + 1

    response = await call_next(request)

    # Security headers on every response.
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'"
    )
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


# Hard request-body ceiling (streaming; defeats chunked-encoding bypass).
app.add_middleware(BodySizeLimitMiddleware, max_bytes=config.MAX_BODY_BYTES)

# Optional CORS lockdown (only if origins are explicitly configured).
if config.CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
        allow_credentials=False,
    )


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@app.get("/api/platforms")
def list_platforms():
    """Return the available conversion targets for the UI dropdown."""
    return [
        {
            "key": p.key,
            "label": p.label,
            "language": p.language,
            "accepts_table": p.accepts_table,
        }
        for p in PLATFORMS.values()
    ]


@app.post("/api/convert")
def convert_rule(req: ConvertRequest):
    """Convert a Sigma rule to the requested platform's query language."""
    try:
        future = _executor.submit(convert, req.rule, req.platform, req.table)
        result = future.result(timeout=config.CONVERT_TIMEOUT_S)
        return result
    except FuturesTimeout:
        return JSONResponse(
            status_code=504,
            content={"error": "Conversion timed out. The rule is too complex or malformed."},
        )
    except ConversionError as exc:
        # Expected, user-facing validation/conversion errors are safe to return.
        return JSONResponse(status_code=400, content={"error": str(exc)})
    except Exception as exc:  # noqa: BLE001 - last-resort guard, sanitized
        if config.DEBUG_ERRORS:
            return JSONResponse(status_code=500, content={"error": f"Unexpected error: {exc}"})
        return JSONResponse(status_code=500, content={"error": "Internal error during conversion."})


@app.get("/api/health")
def health():
    return {"status": "ok", "platforms": list(PLATFORMS)}


# Serve the static frontend at the root. Mounted last so /api/* wins.
app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
