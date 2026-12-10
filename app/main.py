"""FastAPI application entrypoint for Night Watch Pro."""

from __future__ import annotations

import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.config import configure_logging
from app.db.session import db_session, engine, init_db
from app.models import ApiError
from app.observability.metrics import metrics_store
from app.routers import (
    auth_router,
    dashboard_router,
    intelligence_router,
    investigations_router,
    rules_router,
)
from app.security.auth import seed_default_users
from app.security.middleware import SecurityAndObservabilityMiddleware
from app.session_manager import SessionManager
from app.validator import validate_event_structure

configure_logging()
logger = logging.getLogger("night_watch")

STATIC_DIR = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with db_session() as db:
        seed_default_users(db)
    yield


app = FastAPI(
    title="Night Watch Pro — Fraud Detection & Investigation Platform",
    version="2.0.0",
    description="Real-time deterministic fraud rule engine, double-entry ledger, and investigation platform.",
    lifespan=lifespan,
)

cors_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(SecurityAndObservabilityMiddleware)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.include_router(auth_router.router)
app.include_router(dashboard_router.router)
app.include_router(investigations_router.router)
app.include_router(rules_router.router)
app.include_router(intelligence_router.router)

init_db()
with db_session() as _db:
    seed_default_users(_db)

session_manager = SessionManager()


@app.get("/", include_in_schema=False)
async def ui_root():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return JSONResponse({"service": "Night Watch Pro", "docs": "/docs"})


@app.get("/health", tags=["Observability"])
async def health() -> dict[str, str]:
    """Primary health check endpoint."""
    return {"status": "ok"}


@app.get("/health/live", tags=["Observability"])
async def liveness() -> dict[str, str]:
    """Kubernetes/container liveness probe."""
    return {"status": "alive"}


@app.get("/health/ready", tags=["Observability"])
async def readiness() -> JSONResponse:
    """Readiness probe verifying database connectivity."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return JSONResponse(status_code=200, content={"status": "ready", "database": "connected"})
    except Exception:
        return JSONResponse(status_code=503, content={"status": "not_ready", "database": "unavailable"})


@app.get("/metrics", tags=["Observability"])
async def metrics() -> PlainTextResponse:
    """Prometheus metrics endpoint."""
    text_out = metrics_store.render_prometheus(active_sessions=len(session_manager._sessions))
    return PlainTextResponse(content=text_out, media_type="text/plain; version=0.0.4")


@app.post("/decide", tags=["Decision Engine"])
async def decide(request: Request) -> JSONResponse:
    """Process a single event and return the synchronous decision."""
    try:
        raw_body = await request.body()
        try:
            payload: Any = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise ApiError(400, "MALFORMED_JSON") from exc

        if not isinstance(payload, dict):
            raise ApiError(400, "MALFORMED_JSON")

        ts = validate_event_structure(payload)
        status_code, body = await session_manager.handle_event(payload, ts)
        if status_code == 200 and "decision" in body:
            metrics_store.inc_decision(body["decision"])
        return JSONResponse(status_code=status_code, content=body)

    except ApiError as err:
        return JSONResponse(status_code=err.status_code, content={"error": err.error_code})
    except Exception:
        logger.exception("Unhandled error in /decide")
        return JSONResponse(status_code=500, content={"error": "INTERNAL_ERROR"})
