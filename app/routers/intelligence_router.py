"""Fraud Network Graph, Event Replay, Risk Analytics, and Audit/Reconciliation endpoints (Phases 10-12)."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AccountRecord,
    AuditLogRecord,
    ConfirmedFraudPayee,
    DecisionRecord,
    EventRecord,
    RulesetRecord,
    SessionRecord,
)
from app.db.session import get_db
from app.ledger import NightLedger, deserialize_compiled_ruleset
from app.security.auth import AuthPrincipal, record_audit_log, require_roles
from app.security.middleware import correlation_id_ctx
from app.services.accounting import reconcile_session

router = APIRouter(prefix="/api/v1", tags=["Intelligence & Audit"])


class ReplayRequest(BaseModel):
    session_id: str
    ruleset_id: Optional[int] = None


@router.get("/graph/network")
def get_fraud_network(
    session_id: Optional[str] = None,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    eq = select(EventRecord).where(EventRecord.status == "PROCESSED")
    if session_id:
        eq = eq.where(EventRecord.session_id == session_id)
    events = db.execute(eq.order_by(EventRecord.id.asc())).scalars().all()

    fq = select(ConfirmedFraudPayee)
    if session_id:
        fq = fq.where(ConfirmedFraudPayee.session_id == session_id)
    fraud_payees = {f.counterparty_account_id for f in db.execute(fq).scalars().all()}

    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    for ev in events:
        p = ev.payload_json
        acct = p.get("account_id")
        cust = p.get("customer", {}).get("id") if isinstance(p.get("customer"), dict) else None
        dev = p.get("device_id")

        if acct and acct not in nodes:
            nodes[acct] = {"id": acct, "type": "ACCOUNT", "label": acct, "risk": "NORMAL"}
        if cust and cust not in nodes:
            nodes[cust] = {"id": cust, "type": "CUSTOMER", "label": cust, "risk": "NORMAL"}
        if dev and dev not in nodes:
            nodes[dev] = {"id": dev, "type": "DEVICE", "label": dev, "risk": "NORMAL"}

        if cust and acct:
            edges.append({"source": cust, "target": acct, "type": "OWNS"})
        if cust and dev:
            edges.append({"source": cust, "target": dev, "type": "USES_DEVICE", "seq": ev.seq})

        if ev.event_type == "TRANSFER" and isinstance(p.get("counterparty"), dict):
            cp = p["counterparty"]["account_id"]
            is_fraud = cp in fraud_payees
            if cp not in nodes:
                nodes[cp] = {
                    "id": cp,
                    "type": "COUNTERPARTY",
                    "label": cp,
                    "risk": "CONFIRMED_FRAUD" if is_fraud else "NORMAL",
                }
            elif is_fraud:
                nodes[cp]["risk"] = "CONFIRMED_FRAUD"
            if acct:
                edges.append({
                    "source": acct,
                    "target": cp,
                    "type": "TRANSFER",
                    "amount": p.get("amount"),
                    "rail": p.get("rail"),
                    "seq": ev.seq,
                    "suspicious": is_fraud,
                })

    return {"nodes": list(nodes.values()), "edges": edges}


@router.post("/replay/run")
def run_non_destructive_replay(
    req: ReplayRequest,
    principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    """Deterministically replay a session's persisted events without mutating any ledger or DB state."""
    srec = db.get(SessionRecord, req.session_id)
    if srec is None:
        raise HTTPException(status_code=404, detail="Session not found")

    if req.ruleset_id is not None:
        rs_rec = db.get(RulesetRecord, req.ruleset_id)
        if rs_rec is None:
            raise HTTPException(status_code=404, detail="Ruleset not found")
    else:
        rs_rec = db.execute(
            select(RulesetRecord)
            .where(RulesetRecord.session_id == req.session_id, RulesetRecord.is_active.is_(True))
            .order_by(RulesetRecord.id.desc())
        ).scalars().first()
        if rs_rec is None:
            raise HTTPException(status_code=404, detail="No ruleset found for session")

    ruleset = deserialize_compiled_ruleset(rs_rec.compiled_json)
    accounts = db.execute(
        select(AccountRecord).where(AccountRecord.session_id == req.session_id)
    ).scalars().all()
    acc_init = [
        {"account_id": a.account_id, "customer_id": a.customer_id, "balance": int(a.opening_balance)}
        for a in accounts
    ]

    # Pure in-memory shadow ledger (db=None guarantees zero DB mutation!)
    shadow_ledger = NightLedger(
        session_id=req.session_id,
        accounts=acc_init,
        hold_capacity_per_hour=srec.hold_capacity_per_hour,
        ruleset=ruleset,
    )

    events = db.execute(
        select(EventRecord)
        .where(EventRecord.session_id == req.session_id, EventRecord.status == "PROCESSED")
        .order_by(EventRecord.seq.asc())
    ).scalars().all()
    orig_decisions = {
        d.seq: d
        for d in db.execute(select(DecisionRecord).where(DecisionRecord.session_id == req.session_id)).scalars().all()
    }

    comparisons = []
    diffs = 0
    for ev in events:
        if ev.event_type == "RULES_UPDATE" and req.ruleset_id is None:
            # In same-version replay, respect historical RULES_UPDATE
            pass
        res = shadow_ledger.process_event(ev.payload_json, datetime.fromisoformat(ev.ts), db=None)
        orig = orig_decisions.get(ev.seq)
        orig_dec = orig.decision if orig else None
        changed = orig_dec is not None and orig_dec != res["decision"]
        if changed:
            diffs += 1
        comparisons.append({
            "seq": ev.seq,
            "event_type": ev.event_type,
            "original_decision": orig_dec,
            "replayed_decision": res["decision"],
            "changed": changed,
            "replayed_reason_codes": res["reason_codes"],
            "replayed_matched_rules": res["matched_rules"],
            "facts": res.get("facts", {}),
            "explanation": res.get("explanation", ""),
        })

    record_audit_log(
        db,
        actor=principal.username,
        role=principal.role,
        action="EVENT_REPLAY_EXECUTED",
        resource_type="session",
        resource_id=req.session_id,
        details={"ruleset_version": ruleset.version, "events_replayed": len(comparisons), "diffs": diffs},
        correlation_id=correlation_id_ctx.get(""),
    )
    db.commit()

    return {
        "session_id": req.session_id,
        "ruleset_version": ruleset.version,
        "events_replayed": len(comparisons),
        "decision_diffs": diffs,
        "results": comparisons,
    }


@router.get("/analytics/risk-profiles")
def get_risk_profiles(
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> list[dict]:
    accounts = db.execute(select(AccountRecord)).scalars().all()
    decisions = db.execute(select(DecisionRecord).where(DecisionRecord.account_id.is_not(None))).scalars().all()

    by_acct: dict[tuple[str, str], list[DecisionRecord]] = {}
    for d in decisions:
        by_acct.setdefault((d.session_id, d.account_id or ""), []).append(d)

    profiles = []
    for a in accounts:
        decs = by_acct.get((a.session_id, a.account_id), [])
        avg_risk = round(sum(d.risk_score for d in decs) / len(decs), 1) if decs else 0.0
        flagged = sum(1 for d in decs if d.decision in ("HOLD", "DECLINE"))
        profiles.append({
            "session_id": a.session_id,
            "account_id": a.account_id,
            "customer_id": a.customer_id,
            "is_frozen": a.is_frozen,
            "total_txns": len(decs),
            "flagged_txns": flagged,
            "avg_risk_score": avg_risk,
            "available_balance": a.available_balance,
            "reserved_balance": a.reserved_balance,
        })
    profiles.sort(key=lambda x: (-x["avg_risk_score"], -x["flagged_txns"]))
    return profiles


@router.get("/analytics/fraud-categories")
def get_fraud_categories(
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> list[dict]:
    decisions = db.execute(select(DecisionRecord).where(DecisionRecord.amount.is_not(None))).scalars().all()
    counts: dict[str, dict] = {}
    for d in decisions:
        for code in d.reason_codes_json:
            if code not in counts:
                counts[code] = {"reason_code": code, "count": 0, "total_amount": 0}
            counts[code]["count"] += 1
            counts[code]["total_amount"] += int(d.amount or 0)
    return sorted(counts.values(), key=lambda x: -x["count"])


@router.get("/audit/logs")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.execute(select(AuditLogRecord).order_by(AuditLogRecord.id.desc()).limit(limit)).scalars().all()
    return [
        {
            "id": r.id,
            "correlation_id": r.correlation_id,
            "actor": r.actor,
            "role": r.role,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "details": r.details_json,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/audit/reconcile/{session_id}")
def reconcile_session_endpoint(
    session_id: str,
    _principal: AuthPrincipal = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
) -> dict:
    srec = db.get(SessionRecord, session_id)
    if srec is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return reconcile_session(db, session_id)
