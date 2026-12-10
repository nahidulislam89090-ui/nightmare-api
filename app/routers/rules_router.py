"""Rule Management Studio endpoints (Phase 9)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import RulesetRecord
from app.db.session import get_db
from app.feature_engine import compute_facts
from app.ledger import serialize_compiled_ruleset
from app.models import ApiError
from app.rule_compiler import compile_rule_with_diagnostics, compile_ruleset
from app.rule_engine import evaluate_ruleset, extract_referenced_facts
from app.security.auth import AuthPrincipal, record_audit_log, require_roles
from app.security.middleware import correlation_id_ctx

router = APIRouter(prefix="/api/v1/rules", tags=["Rule Studio"])


class CompileRuleRequest(BaseModel):
    id: str = "R-PREVIEW"
    priority: int = 10
    enabled: bool = True
    text: str


class CreateRulesetRequest(BaseModel):
    version: str = Field(min_length=1, max_length=128)
    default: dict[str, str] = Field(default_factory=lambda: {"decision": "APPROVE", "reason": "NONE"})
    rules: list[dict[str, Any]]
    session_id: Optional[str] = None
    activate: bool = False


class TestRulesetRequest(BaseModel):
    ruleset: dict[str, Any]
    event: dict[str, Any]
    available_balance: int = 100000
    facts_override: dict[str, Any] = Field(default_factory=dict)


@router.get("/versions")
def list_ruleset_versions(
    session_id: Optional[str] = None,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> list[dict]:
    q = select(RulesetRecord)
    if session_id:
        q = q.where(RulesetRecord.session_id == session_id)
    rows = db.execute(q.order_by(RulesetRecord.id.desc())).scalars().all()
    return [
        {
            "id": r.id,
            "session_id": r.session_id,
            "version": r.version,
            "default_decision": r.default_decision,
            "default_reason": r.default_reason,
            "is_active": r.is_active,
            "rule_count": len(r.source_json.get("rules", [])),
            "source": r.source_json,
            "compiled": r.compiled_json,
            "created_by": r.created_by,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/compile")
def compile_rule_endpoint(
    req: CompileRuleRequest,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
) -> dict:
    return compile_rule_with_diagnostics(req.model_dump())


@router.post("/test")
def test_ruleset_against_event(
    req: TestRulesetRequest,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
) -> dict:
    try:
        cs = compile_ruleset(req.ruleset)
    except ApiError:
        raise HTTPException(status_code=422, detail="Ruleset compilation failed")

    ts_str = req.event.get("ts", "2026-12-10T22:00:00+06:00")
    ts = datetime.fromisoformat(ts_str)
    fact_names = extract_referenced_facts(cs)
    facts = compute_facts(
        fact_names=fact_names,
        event=req.event,
        ts=ts,
        history=[],
        available_balance=req.available_balance,
        confirmed_fraud_payees=set(),
    )
    facts.update(req.facts_override)
    decision, reason_codes, matched_rules, should_freeze = evaluate_ruleset(cs, req.event, facts)
    return {
        "decision": decision,
        "reason_codes": reason_codes,
        "matched_rules": matched_rules,
        "freeze": should_freeze,
        "facts": facts,
    }


@router.post("/versions", status_code=201)
def create_ruleset_version(
    req: CreateRulesetRequest,
    principal: AuthPrincipal = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    source = {"version": req.version, "default": req.default, "rules": req.rules}
    try:
        compiled = compile_ruleset(source)
    except ApiError:
        raise HTTPException(status_code=422, detail="Ruleset compilation failed; invalid ruleset cannot be saved")

    if req.activate:
        old_q = select(RulesetRecord).where(RulesetRecord.is_active.is_(True))
        if req.session_id:
            old_q = old_q.where(RulesetRecord.session_id == req.session_id)
        else:
            old_q = old_q.where(RulesetRecord.session_id.is_(None))
        for old in db.execute(old_q).scalars().all():
            old.is_active = False

    rec = RulesetRecord(
        session_id=req.session_id,
        version=compiled.version,
        default_decision=compiled.default_decision,
        default_reason=compiled.default_reason,
        is_active=req.activate,
        source_json=source,
        compiled_json=serialize_compiled_ruleset(compiled),
        created_by=principal.username,
    )
    db.add(rec)
    db.flush()

    record_audit_log(
        db,
        actor=principal.username,
        role=principal.role,
        action="RULESET_CREATED",
        resource_type="ruleset",
        resource_id=str(rec.id),
        details={"version": req.version, "activated": req.activate},
        correlation_id=correlation_id_ctx.get(""),
    )
    db.commit()
    return {"id": rec.id, "version": rec.version, "is_active": rec.is_active}


@router.post("/versions/{ruleset_id}/activate")
@router.post("/versions/{ruleset_id}/rollback")
def activate_or_rollback_ruleset(
    ruleset_id: int,
    principal: AuthPrincipal = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    target = db.get(RulesetRecord, ruleset_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Ruleset version not found")

    old_q = select(RulesetRecord).where(RulesetRecord.is_active.is_(True))
    if target.session_id:
        old_q = old_q.where(RulesetRecord.session_id == target.session_id)
    else:
        old_q = old_q.where(RulesetRecord.session_id.is_(None))
    for old in db.execute(old_q).scalars().all():
        old.is_active = False

    target.is_active = True
    record_audit_log(
        db,
        actor=principal.username,
        role=principal.role,
        action="RULESET_ACTIVATED",
        resource_type="ruleset",
        resource_id=str(target.id),
        details={"version": target.version, "session_id": target.session_id},
        correlation_id=correlation_id_ctx.get(""),
    )
    db.commit()
    return {"status": "activated", "id": target.id, "version": target.version}
