"""Authentication and user management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import UserRecord
from app.db.session import get_db
from app.security.auth import (
    AuthPrincipal,
    create_jwt,
    get_current_principal,
    hash_password,
    record_audit_log,
    require_roles,
    verify_password,
)
from app.security.middleware import correlation_id_ctx

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=128)
    password: str = Field(min_length=8, max_length=256)
    role: str = Field(pattern="^(ADMIN|ANALYST|SERVICE)$")


@router.post("/login")
def login(req: LoginRequest, db: Session = Depends(get_db)) -> dict:
    user = db.execute(select(UserRecord).where(UserRecord.username == req.username)).scalar_one_or_none()
    if user is None or not user.is_active or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    token = create_jwt(user.username, user.role)
    record_audit_log(
        db,
        actor=user.username,
        role=user.role,
        action="USER_LOGIN",
        resource_type="user",
        resource_id=user.username,
        correlation_id=correlation_id_ctx.get(""),
    )
    db.commit()
    return {"access_token": token, "token_type": "bearer", "username": user.username, "role": user.role}


@router.get("/me")
def me(principal: AuthPrincipal = Depends(get_current_principal)) -> dict:
    return {"username": principal.username, "role": principal.role, "auth_type": principal.auth_type}


@router.post("/users", status_code=201)
def create_user(
    req: CreateUserRequest,
    principal: AuthPrincipal = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    existing = db.execute(select(UserRecord).where(UserRecord.username == req.username)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Username already exists")

    user = UserRecord(
        username=req.username,
        password_hash=hash_password(req.password),
        role=req.role,
        is_active=True,
    )
    db.add(user)
    record_audit_log(
        db,
        actor=principal.username,
        role=principal.role,
        action="USER_CREATED",
        resource_type="user",
        resource_id=req.username,
        details={"role": req.role},
        correlation_id=correlation_id_ctx.get(""),
    )
    db.commit()
    return {"username": user.username, "role": user.role, "is_active": user.is_active}
