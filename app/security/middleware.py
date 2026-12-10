"""Security middleware: correlation IDs, structured JSON logging, rate limiting, size limits, headers."""

from __future__ import annotations

import contextvars
import json
import logging
import os
import threading
import time
import uuid
from collections import deque
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

correlation_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="")

MAX_REQUEST_BYTES = int(os.getenv("MAX_REQUEST_BYTES", str(1024 * 1024)))  # 1 MB
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "1200"))


class JsonLogFormatter(logging.Formatter):
    """Structured JSON formatter with correlation_id injection."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "correlation_id": correlation_id_ctx.get(""),
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def mask_sensitive(data: dict[str, Any]) -> dict[str, Any]:
    """Mask sensitive fields before logging."""
    masked = dict(data)
    for k in ("password", "password_hash", "token", "secret", "authorization", "x-api-key"):
        if k in masked:
            masked[k] = "***REDACTED***"
    return masked


class SlidingWindowRateLimiter:
    def __init__(self, limit_per_min: int) -> None:
        self.limit = limit_per_min
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            dq = self._buckets.setdefault(key, deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.limit:
                return False
            dq.append(now)
            return True


rate_limiter = SlidingWindowRateLimiter(RATE_LIMIT_PER_MIN)


class SecurityAndObservabilityMiddleware(BaseHTTPMiddleware):
    """Adds correlation IDs, size limits, rate limiting, security headers, and metrics."""

    async def dispatch(self, request: Request, call_next):
        from app.observability.metrics import metrics_store

        cid = request.headers.get("X-Correlation-ID") or str(uuid.uuid4())
        token = correlation_id_ctx.set(cid)
        start = time.perf_counter()

        try:
            # Request size check via Content-Length header
            cl = request.headers.get("content-length")
            if cl and int(cl) > MAX_REQUEST_BYTES:
                metrics_store.inc_error(413)
                return JSONResponse(status_code=413, content={"error": "PAYLOAD_TOO_LARGE"})

            # Rate limit check (exempt /health and /metrics)
            path = request.url.path
            if path not in ("/health", "/health/live", "/health/ready", "/metrics"):
                client_ip = request.client.host if request.client else "unknown"
                if not rate_limiter.allow(client_ip):
                    metrics_store.inc_error(429)
                    return JSONResponse(status_code=429, content={"error": "RATE_LIMIT_EXCEEDED"})

            response = await call_next(request)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            metrics_store.observe_request(request.method, path, response.status_code, elapsed_ms)

            response.headers["X-Correlation-ID"] = cid
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response
        finally:
            correlation_id_ctx.reset(token)
