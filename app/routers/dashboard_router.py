"""Fraud monitoring dashboard endpoints (Phase 7)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import AccountRecord, DecisionRecord, HoldRecordDB, SessionRecord
from app.db.session import get_db
from app.security.auth import AuthPrincipal, require_roles

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_summary(
    session_id: Optional[str] = None,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST", "SERVICE")),
    db: Session = Depends(get_db),
) -> dict:
    q = select(DecisionRecord).where(DecisionRecord.event_type.in_(["TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY", "SALARY_CREDIT", "REMITTANCE_IN"]))
    if session_id:
        q = q.where(DecisionRecord.session_id == session_id)
    decisions = db.execute(q).scalars().all()

    total = len(decisions)
    approved = sum(1 for d in decisions if d.decision == "APPROVE")
    declined = sum(1 for d in decisions if d.decision == "DECLINE")
    held = sum(1 for d in decisions if d.decision == "HOLD")
    suspicious = sum(1 for d in decisions if d.decision in ("HOLD", "DECLINE") or d.risk_score >= 60)
    total_volume = sum(int(d.amount or 0) for d in decisions)

    hq = select(func.count(HoldRecordDB.id)).where(HoldRecordDB.status == "OPEN")
    if session_id:
        hq = hq.where(HoldRecordDB.session_id == session_id)
    pending_holds = int(db.execute(hq).scalar_one())

    aq = select(func.count(AccountRecord.id)).where(AccountRecord.is_frozen.is_(True))
    if session_id:
        aq = aq.where(AccountRecord.session_id == session_id)
    frozen_accounts = int(db.execute(aq).scalar_one())

    active_sessions = int(db.execute(select(func.count(SessionRecord.session_id)).where(SessionRecord.status == "ACTIVE")).scalar_one())
    total_sessions = int(db.execute(select(func.count(SessionRecord.session_id))).scalar_one())

    return {
        "total_transactions": total,
        "approved_transactions": approved,
        "declined_transactions": declined,
        "held_transactions": held,
        "suspicious_transactions": suspicious,
        "pending_holds": pending_holds,
        "frozen_accounts": frozen_accounts,
        "active_sessions": active_sessions,
        "total_sessions": total_sessions,
        "total_volume_taka": total_volume,
    }


@router.get("/transactions")
def list_transactions(
    session_id: Optional[str] = None,
    decision: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST", "SERVICE")),
    db: Session = Depends(get_db),
) -> dict:
    q = select(DecisionRecord).where(DecisionRecord.amount.is_not(None))
    if session_id:
        q = q.where(DecisionRecord.session_id == session_id)
    if decision:
        q = q.where(DecisionRecord.decision == decision.upper())
    if search:
        like = f"%{search}%"
        q = q.where(
            (DecisionRecord.account_id.ilike(like))
            | (DecisionRecord.session_id.ilike(like))
            | (DecisionRecord.explanation.ilike(like))
        )

    rows = db.execute(q.order_by(DecisionRecord.id.desc()).offset(offset).limit(limit)).scalars().all()
    total_q = select(func.count(DecisionRecord.id)).where(DecisionRecord.amount.is_not(None))
    if session_id:
        total_q = total_q.where(DecisionRecord.session_id == session_id)
    if decision:
        total_q = total_q.where(DecisionRecord.decision == decision.upper())
    total = int(db.execute(total_q).scalar_one())

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "id": r.id,
                "session_id": r.session_id,
                "seq": r.seq,
                "event_type": r.event_type,
                "account_id": r.account_id,
                "amount": r.amount,
                "decision": r.decision,
                "reason_codes": r.reason_codes_json,
                "matched_rules": r.matched_rules_json,
                "actions": r.actions_json,
                "balance_after": r.balance_after,
                "risk_score": r.risk_score,
                "ruleset_version": r.ruleset_version,
                "explanation": r.explanation,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.get("/accounts")
def list_accounts(
    session_id: Optional[str] = None,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST", "SERVICE")),
    db: Session = Depends(get_db),
) -> list[dict]:
    q = select(AccountRecord)
    if session_id:
        q = q.where(AccountRecord.session_id == session_id)
    rows = db.execute(q.order_by(AccountRecord.session_id, AccountRecord.account_id)).scalars().all()
    return [
        {
            "session_id": a.session_id,
            "account_id": a.account_id,
            "customer_id": a.customer_id,
            "opening_balance": a.opening_balance,
            "available_balance": a.available_balance,
            "reserved_balance": a.reserved_balance,
            "is_frozen": a.is_frozen,
        }
        for a in rows
    ]


@router.get("/volume")
def get_volume_series(
    session_id: Optional[str] = None,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST", "SERVICE")),
    db: Session = Depends(get_db),
) -> list[dict]:
    q = select(DecisionRecord).where(DecisionRecord.amount.is_not(None)).order_by(DecisionRecord.id.asc())
    if session_id:
        q = q.where(DecisionRecord.session_id == session_id)
    rows = db.execute(q).scalars().all()

    buckets: dict[str, dict] = {}
    for r in rows:
        key = r.event_type
        if key not in buckets:
            buckets[key] = {"event_type": key, "count": 0, "amount": 0, "flagged": 0}
        buckets[key]["count"] += 1
        buckets[key]["amount"] += int(r.amount or 0)
        if r.decision in ("HOLD", "DECLINE"):
            buckets[key]["flagged"] += 1
    return list(buckets.values())
