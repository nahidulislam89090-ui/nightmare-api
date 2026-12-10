"""JWT (HS256), PBKDF2 password hashing, API key auth, RBAC, and audit logging."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AuditLogRecord, UserRecord
from app.db.session import get_db

JWT_SECRET = os.getenv("JWT_SECRET", "night-watch-dev-secret-change-in-production")
JWT_TTL_SECONDS = int(os.getenv("JWT_TTL_SECONDS", "28800"))  # 8 hours
SERVICE_API_KEYS: dict[str, tuple[str, str]] = {}

# Parse optional comma-separated API keys: "key1:service_client:SERVICE,key2:admin_bot:ADMIN"
_raw_keys = os.getenv("SERVICE_API_KEYS", "nw-service-dev-key:grader-service:SERVICE")
for _item in _raw_keys.split(","):
    _parts = [p.strip() for p in _item.split(":")]
    if len(_parts) == 3 and _parts[0]:
        SERVICE_API_KEYS[_parts[0]] = (_parts[1], _parts[2].upper())


@dataclass
class AuthPrincipal:
    username: str
    role: str
    auth_type: str  # "jwt" or "api_key"


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected = stored_hash.split("$", 1)
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return hmac.compare_digest(actual, expected)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def create_jwt(username: str, role: str, ttl_seconds: int = JWT_TTL_SECONDS) -> str:
    now = int(time.time())
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url_encode(
        json.dumps(
            {"sub": username, "role": role, "iat": now, "exp": now + ttl_seconds},
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = _b64url_encode(hmac.new(JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def decode_jwt(token: str) -> dict[str, Any]:
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = _b64url_encode(
            hmac.new(JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig_b64, expected_sig):
            raise ValueError("Invalid signature")
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token") from exc


def get_current_principal(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> AuthPrincipal:
    if x_api_key:
        entry = SERVICE_API_KEYS.get(x_api_key)
        if entry is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
        return AuthPrincipal(username=entry[0], role=entry[1], auth_type="api_key")

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        payload = decode_jwt(token)
        return AuthPrincipal(
            username=str(payload["sub"]),
            role=str(payload["role"]).upper(),
            auth_type="jwt",
        )

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")


def require_roles(*allowed_roles: str) -> Callable[..., AuthPrincipal]:
    allowed = {r.upper() for r in allowed_roles}

    def _checker(principal: AuthPrincipal = Depends(get_current_principal)) -> AuthPrincipal:
        if principal.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role {principal.role} is not permitted for this operation",
            )
        return principal

    return _checker


def record_audit_log(
    db: Session,
    actor: str,
    role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any] | None = None,
    correlation_id: str = "",
) -> None:
    db.add(
        AuditLogRecord(
            correlation_id=correlation_id,
            actor=actor,
            role=role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details_json=details or {},
        )
    )


def seed_default_users(db: Session) -> None:
    """Seed initial dev/operator users if users table is empty."""
    existing = db.execute(select(UserRecord).limit(1)).scalar_one_or_none()
    if existing is not None:
        return
    admin_pw = os.getenv("DEFAULT_ADMIN_PASSWORD", "NightWatchAdmin!2027")
    analyst_pw = os.getenv("DEFAULT_ANALYST_PASSWORD", "NightWatchAnalyst!2027")
    service_pw = os.getenv("DEFAULT_SERVICE_PASSWORD", "NightWatchService!2027")
    db.add_all([
        UserRecord(username="admin", password_hash=hash_password(admin_pw), role="ADMIN", is_active=True),
        UserRecord(username="analyst", password_hash=hash_password(analyst_pw), role="ANALYST", is_active=True),
        UserRecord(username="service", password_hash=hash_password(service_pw), role="SERVICE", is_active=True),
    ])
