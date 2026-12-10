"""Analyst Investigation Console endpoints (Phase 8)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AnalystVerdictRecord,
    DecisionRecord,
    EventRecord,
    HoldRecordDB,
)
from app.db.session import get_db
from app.security.auth import AuthPrincipal, record_audit_log, require_roles
from app.security.middleware import correlation_id_ctx

router = APIRouter(prefix="/api/v1/investigations", tags=["Investigations"])


class VerdictSubmission(BaseModel):
    verdict: str = Field(pattern="^(FRAUD|LEGIT)$")
    comment: str = Field(default="", max_length=1000)


@router.get("/queue")
def get_investigation_queue(
    status_filter: Optional[str] = Query(default="OPEN"),
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> list[dict]:
    q = select(HoldRecordDB)
    if status_filter and status_filter != "ALL":
        q = q.where(HoldRecordDB.status == status_filter)
    holds = db.execute(q.order_by(HoldRecordDB.id.desc())).scalars().all()

    results = []
    for h in holds:
        dec = db.execute(
            select(DecisionRecord).where(
                DecisionRecord.session_id == h.session_id,
                DecisionRecord.seq == h.seq,
            )
        ).scalar_one_or_none()
        results.append({
            "session_id": h.session_id,
            "seq": h.seq,
            "account_id": h.account_id,
            "amount": h.amount,
            "event_type": h.event_type,
            "rail": h.rail,
            "counterparty_account_id": h.counterparty_account_id,
            "status": h.status,
            "reason_codes": dec.reason_codes_json if dec else [],
            "matched_rules": dec.matched_rules_json if dec else [],
            "risk_score": dec.risk_score if dec else 0,
            "explanation": dec.explanation if dec else "",
            "created_at": h.created_at.isoformat(),
        })
    return results


@router.get("/activity")
def get_analyst_activity(
    limit: int = Query(default=50, ge=1, le=200),
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.execute(select(AnalystVerdictRecord).order_by(AnalystVerdictRecord.id.desc()).limit(limit)).scalars().all()
    return [
        {
            "id": r.id,
            "session_id": r.session_id,
            "ref_seq": r.ref_seq,
            "verdict": r.verdict,
            "analyst_id": r.analyst_id,
            "comment": r.comment,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/{session_id}/{seq}")
def get_case_details(
    session_id: str,
    seq: int,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    ev = db.execute(
        select(EventRecord).where(EventRecord.session_id == session_id, EventRecord.seq == seq)
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Transaction event not found")

    dec = db.execute(
        select(DecisionRecord).where(DecisionRecord.session_id == session_id, DecisionRecord.seq == seq)
    ).scalar_one_or_none()
    hold = db.execute(
        select(HoldRecordDB).where(HoldRecordDB.session_id == session_id, HoldRecordDB.seq == seq)
    ).scalar_one_or_none()
    verdicts = db.execute(
        select(AnalystVerdictRecord).where(
            AnalystVerdictRecord.session_id == session_id,
            AnalystVerdictRecord.ref_seq == seq,
        ).order_by(AnalystVerdictRecord.id.asc())
    ).scalars().all()

    history = db.execute(
        select(DecisionRecord).where(
            DecisionRecord.session_id == session_id,
            DecisionRecord.account_id == ev.account_id,
        ).order_by(DecisionRecord.seq.asc())
    ).scalars().all() if ev.account_id else []

    return {
        "event": ev.payload_json,
        "decision": {
            "decision": dec.decision,
            "reason_codes": dec.reason_codes_json,
            "matched_rules": dec.matched_rules_json,
            "facts": dec.facts_json,
            "explanation": dec.explanation,
            "risk_score": dec.risk_score,
            "ruleset_version": dec.ruleset_version,
        } if dec else None,
        "hold_status": hold.status if hold else None,
        "verdicts": [
            {
                "verdict": v.verdict,
                "analyst_id": v.analyst_id,
                "comment": v.comment,
                "created_at": v.created_at.isoformat(),
            }
            for v in verdicts
        ],
        "account_history": [
            {
                "seq": h.seq,
                "event_type": h.event_type,
                "amount": h.amount,
                "decision": h.decision,
                "balance_after": h.balance_after,
            }
            for h in history
        ],
    }


@router.post("/{session_id}/{seq}/verdict")
async def submit_verdict(
    session_id: str,
    seq: int,
    req: VerdictSubmission,
    principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    from app.main import session_manager

    hold = db.execute(
        select(HoldRecordDB).where(HoldRecordDB.session_id == session_id, HoldRecordDB.seq == seq)
    ).scalar_one_or_none()
    if hold is None:
        raise HTTPException(status_code=404, detail="Hold record not found for this transaction")
    if hold.status != "OPEN":
        raise HTTPException(status_code=409, detail=f"Hold already resolved with status {hold.status}")

    ctx = await session_manager.get_or_recover_session(session_id)
    if ctx is None:
        raise HTTPException(status_code=404, detail="Session not found")

    async with ctx.cond:
        result = ctx.ledger._apply_analyst_verdict(
            seq=seq,
            ref_seq=seq,
            verdict=req.verdict,
            analyst_id=principal.username,
            comment=req.comment,
            db=db,
        )
        record_audit_log(
            db,
            actor=principal.username,
            role=principal.role,
            action="ANALYST_VERDICT_SUBMITTED",
            resource_type="hold",
            resource_id=f"{session_id}:{seq}",
            details={"verdict": req.verdict, "comment": req.comment, "result": result},
            correlation_id=correlation_id_ctx.get(""),
        )
        db.commit()

    return {"status": "ok", "session_id": session_id, "seq": seq, "verdict": req.verdict, **result}
