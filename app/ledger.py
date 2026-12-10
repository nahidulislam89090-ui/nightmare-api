"""Database-backed bank ledger, decision pipeline (§10), double-entry accounting, and recovery."""

from __future__ import annotations

import json
from datetime import date, datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AccountRecord,
    AnalystVerdictRecord,
    ConfirmedFraudPayee,
    DecisionRecord,
    EventRecord,
    HoldCapacityUsage,
    HoldRecordDB,
    RulesetRecord,
    SessionRecord,
)
from app.feature_engine import compute_facts
from app.models import (
    ACK_BODY,
    MONEY_IN_TYPES,
    MONEY_OUT_TYPES,
    CompiledRule,
    CompiledRuleset,
    HistoryEntry,
    HoldRecord,
)
from app.rule_engine import evaluate_ruleset, extract_referenced_facts
from app.services.accounting import (
    record_hold_capture_legit,
    record_hold_release_fraud,
    record_hold_reserve,
    record_money_in,
    record_money_out_approve,
    record_opening_balance,
)


def _format_fact_val(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def compute_deterministic_risk_score(
    decision: str,
    matched_rules: list[str],
    reason_codes: list[str],
) -> int:
    """Compute a deterministic, explainable 0-100 risk score from rule-engine outputs."""
    if decision == "DECLINE":
        base = 90
    elif decision == "HOLD":
        base = 65
    elif reason_codes == ["HOLD_CAPACITY_EXCEEDED"]:
        base = 60
    else:
        base = 5
    bonus = min(10, len(matched_rules) * 5)
    return min(100, base + bonus)


def serialize_compiled_ruleset(cs: CompiledRuleset) -> dict[str, Any]:
    return {
        "version": cs.version,
        "default_decision": cs.default_decision,
        "default_reason": cs.default_reason,
        "rules": [
            {
                "id": r.id,
                "priority": r.priority,
                "enabled": r.enabled,
                "when": r.when,
                "decision": r.decision,
                "reason": r.reason,
                "freeze": r.freeze,
                "stop": r.stop,
            }
            for r in cs.rules
        ],
    }


def deserialize_compiled_ruleset(data: dict[str, Any]) -> CompiledRuleset:
    return CompiledRuleset(
        version=data["version"],
        default_decision=data["default_decision"],
        default_reason=data["default_reason"],
        rules=[
            CompiledRule(
                id=r["id"],
                priority=r["priority"],
                enabled=r["enabled"],
                when=r["when"],
                decision=r["decision"],
                reason=r["reason"],
                freeze=r["freeze"],
                stop=r["stop"],
            )
            for r in data["rules"]
        ],
    )


class NightLedger:
    """Persistent per-night state for balances, holds, freezes, ruleset, and history."""

    def __init__(
        self,
        session_id: str,
        accounts: list[dict[str, Any]],
        hold_capacity_per_hour: int,
        ruleset: CompiledRuleset,
    ) -> None:
        self.session_id = session_id
        self.balances: dict[str, int] = {
            acc["account_id"]: int(acc["balance"]) for acc in accounts
        }
        self.known_accounts: set[str] = set(self.balances.keys())
        self.frozen_accounts: set[str] = set()
        self.hold_capacity_per_hour = hold_capacity_per_hour
        self.holds_by_hour: dict[tuple[date, int], int] = {}
        self.open_holds: dict[int, HoldRecord] = {}
        self.confirmed_fraud_payees: set[str] = set()
        self.history: list[HistoryEntry] = []
        self.event_by_seq: dict[int, dict[str, Any]] = {}
        self.ruleset = ruleset

    def persist_initial_accounts(self, db: Session, accounts: list[dict[str, Any]]) -> None:
        for acc in accounts:
            bal = int(acc["balance"])
            db.add(
                AccountRecord(
                    session_id=self.session_id,
                    account_id=acc["account_id"],
                    customer_id=acc["customer_id"],
                    opening_balance=bal,
                    available_balance=bal,
                    reserved_balance=0,
                    is_frozen=False,
                )
            )
            record_opening_balance(db, self.session_id, acc["account_id"], bal)

    @classmethod
    def recover_from_db(cls, db: Session, session_rec: SessionRecord) -> NightLedger:
        """Reconstruct in-memory ledger state deterministically from PostgreSQL/SQLite."""
        sid = session_rec.session_id
        accounts_db = db.execute(
            select(AccountRecord).where(AccountRecord.session_id == sid)
        ).scalars().all()

        ruleset_db = db.execute(
            select(RulesetRecord)
            .where(RulesetRecord.session_id == sid, RulesetRecord.is_active.is_(True))
            .order_by(RulesetRecord.id.desc())
        ).scalars().first()

        if ruleset_db is not None:
            ruleset = deserialize_compiled_ruleset(ruleset_db.compiled_json)
        else:
            ruleset = CompiledRuleset(version="", default_decision="APPROVE", default_reason="NONE", rules=[])

        acc_list = [
            {"account_id": a.account_id, "customer_id": a.customer_id, "balance": int(a.available_balance)}
            for a in accounts_db
        ]
        ledger = cls(
            session_id=sid,
            accounts=acc_list,
            hold_capacity_per_hour=session_rec.hold_capacity_per_hour,
            ruleset=ruleset,
        )
        for a in accounts_db:
            if a.is_frozen:
                ledger.frozen_accounts.add(a.account_id)

        caps = db.execute(
            select(HoldCapacityUsage).where(HoldCapacityUsage.session_id == sid)
        ).scalars().all()
        for c in caps:
            d_str, h_str = c.hour_bucket.split("T")
            ledger.holds_by_hour[(date.fromisoformat(d_str), int(h_str))] = c.used_count

        holds_db = db.execute(
            select(HoldRecordDB).where(HoldRecordDB.session_id == sid)
        ).scalars().all()
        for h in holds_db:
            ledger.open_holds[h.seq] = HoldRecord(
                seq=h.seq,
                account_id=h.account_id,
                amount=int(h.amount),
                event_type=h.event_type,
                rail=h.rail,
                counterparty_account_id=h.counterparty_account_id,
                status=h.status,
            )

        payees_db = db.execute(
            select(ConfirmedFraudPayee).where(ConfirmedFraudPayee.session_id == sid)
        ).scalars().all()
        for p in payees_db:
            ledger.confirmed_fraud_payees.add(p.counterparty_account_id)

        events_db = db.execute(
            select(EventRecord)
            .where(EventRecord.session_id == sid, EventRecord.status == "PROCESSED")
            .order_by(EventRecord.seq.asc())
        ).scalars().all()
        for ev in events_db:
            ledger.event_by_seq[ev.seq] = ev.payload_json
            ledger.history.append(
                HistoryEntry(
                    seq=ev.seq,
                    ts=datetime.fromisoformat(ev.ts),
                    event=ev.payload_json,
                )
            )

        return ledger

    def process_event(self, event: dict[str, Any], ts: datetime, db: Session | None = None) -> dict[str, Any]:
        """Process a valid, in-order, non-duplicate event and persist atomically if `db` is provided."""
        seq = int(event["seq"])
        ev_type = event["type"]

        self.event_by_seq[seq] = event

        if db is not None:
            cust_id = event.get("customer", {}).get("id") if isinstance(event.get("customer"), dict) else None
            db.add(
                EventRecord(
                    session_id=self.session_id,
                    seq=seq,
                    event_type=ev_type,
                    ts=event["ts"],
                    received_at=event["received_at"],
                    customer_id=cust_id,
                    account_id=event.get("account_id"),
                    amount=event.get("amount"),
                    payload_json=event,
                    status="PROCESSED",
                )
            )

        # Non-money events
        if ev_type not in MONEY_IN_TYPES and ev_type not in MONEY_OUT_TYPES:
            if ev_type == "ANALYST_VERDICT":
                self._apply_analyst_verdict(
                    seq=seq,
                    ref_seq=int(event["ref_seq"]),
                    verdict=event["verdict"],
                    analyst_id="system_event",
                    comment="Event stream analyst verdict",
                    db=db,
                )
            elif ev_type == "SESSION_END" and db is not None:
                srec = db.get(SessionRecord, self.session_id)
                if srec is not None:
                    srec.status = "ENDED"

            self.history.append(HistoryEntry(seq=seq, ts=ts, event=event))
            if db is not None:
                db.add(
                    DecisionRecord(
                        session_id=self.session_id,
                        seq=seq,
                        event_type=ev_type,
                        account_id=None,
                        amount=None,
                        decision="ACK",
                        reason_codes_json=["NONE"],
                        matched_rules_json=[],
                        actions_json=[],
                        balance_after=None,
                        facts_json={},
                        ruleset_version=self.ruleset.version,
                        explanation=f"ACK {ev_type}",
                        risk_score=0,
                    )
                )
            return dict(ACK_BODY)

        account_id = event["account_id"]
        amount = int(event["amount"])

        # Step 1: Money coming in
        if ev_type in MONEY_IN_TYPES:
            self.balances[account_id] += amount
            balance_after = self.balances[account_id]
            if db is not None:
                acc_rec = db.execute(
                    select(AccountRecord).where(
                        AccountRecord.session_id == self.session_id,
                        AccountRecord.account_id == account_id,
                    )
                ).scalar_one()
                acc_rec.available_balance = balance_after
                record_money_in(db, self.session_id, seq, ev_type, account_id, amount)
            self.history.append(HistoryEntry(seq=seq, ts=ts, event=event))
            explanation = f"APPROVE {ev_type} of {amount} credited to {account_id}."
            if db is not None:
                db.add(
                    DecisionRecord(
                        session_id=self.session_id,
                        seq=seq,
                        event_type=ev_type,
                        account_id=account_id,
                        amount=amount,
                        decision="APPROVE",
                        reason_codes_json=["NONE"],
                        matched_rules_json=[],
                        actions_json=[],
                        balance_after=balance_after,
                        facts_json={},
                        ruleset_version=self.ruleset.version,
                        explanation=explanation,
                        risk_score=0,
                    )
                )
            return {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": balance_after,
                "explanation": explanation,
            }

        # Step 2: Frozen account
        if account_id in self.frozen_accounts:
            balance_after = self.balances[account_id]
            self.history.append(HistoryEntry(seq=seq, ts=ts, event=event))
            explanation = f"DECLINE {ev_type}: account {account_id} is frozen (ACCOUNT_FROZEN)."
            if db is not None:
                db.add(
                    DecisionRecord(
                        session_id=self.session_id,
                        seq=seq,
                        event_type=ev_type,
                        account_id=account_id,
                        amount=amount,
                        decision="DECLINE",
                        reason_codes_json=["ACCOUNT_FROZEN"],
                        matched_rules_json=[],
                        actions_json=[],
                        balance_after=balance_after,
                        facts_json={},
                        ruleset_version=self.ruleset.version,
                        explanation=explanation,
                        risk_score=95,
                    )
                )
            return {
                "decision": "DECLINE",
                "reason_codes": ["ACCOUNT_FROZEN"],
                "matched_rules": [],
                "actions": [],
                "balance_after": balance_after,
                "explanation": explanation,
            }

        # Step 3: Funds check
        avail = self.balances[account_id]
        if avail < amount:
            self.history.append(HistoryEntry(seq=seq, ts=ts, event=event))
            explanation = f"DECLINE {ev_type}: available balance {avail} < amount {amount} (INSUFFICIENT_FUNDS)."
            if db is not None:
                db.add(
                    DecisionRecord(
                        session_id=self.session_id,
                        seq=seq,
                        event_type=ev_type,
                        account_id=account_id,
                        amount=amount,
                        decision="DECLINE",
                        reason_codes_json=["INSUFFICIENT_FUNDS"],
                        matched_rules_json=[],
                        actions_json=[],
                        balance_after=avail,
                        facts_json={},
                        ruleset_version=self.ruleset.version,
                        explanation=explanation,
                        risk_score=40,
                    )
                )
            return {
                "decision": "DECLINE",
                "reason_codes": ["INSUFFICIENT_FUNDS"],
                "matched_rules": [],
                "actions": [],
                "balance_after": avail,
                "explanation": explanation,
            }

        # Step 4: Rule engine
        fact_names = extract_referenced_facts(self.ruleset)
        facts = compute_facts(
            fact_names=fact_names,
            event=event,
            ts=ts,
            history=self.history,
            available_balance=avail,
            confirmed_fraud_payees=self.confirmed_fraud_payees,
        )
        decision, reason_codes, matched_rules, should_freeze = evaluate_ruleset(
            self.ruleset, event, facts
        )

        # Step 5: Hold capacity
        if decision == "HOLD":
            hour_key = (ts.date(), ts.hour)
            used = self.holds_by_hour.get(hour_key, 0)
            if used >= self.hold_capacity_per_hour:
                decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
            else:
                self.holds_by_hour[hour_key] = used + 1
                if db is not None:
                    bucket_str = f"{ts.date().isoformat()}T{ts.hour:02d}"
                    cap_rec = db.execute(
                        select(HoldCapacityUsage).where(
                            HoldCapacityUsage.session_id == self.session_id,
                            HoldCapacityUsage.hour_bucket == bucket_str,
                        )
                    ).scalar_one_or_none()
                    if cap_rec is None:
                        db.add(HoldCapacityUsage(session_id=self.session_id, hour_bucket=bucket_str, used_count=1))
                    else:
                        cap_rec.used_count += 1

        # Step 6: Freeze
        actions: list[dict[str, str]] = []
        if decision == "DECLINE" and should_freeze:
            actions = [{"type": "FREEZE", "account_id": account_id}]
            self.frozen_accounts.add(account_id)
            if db is not None:
                acc_rec = db.execute(
                    select(AccountRecord).where(
                        AccountRecord.session_id == self.session_id,
                        AccountRecord.account_id == account_id,
                    )
                ).scalar_one()
                acc_rec.is_frozen = True

        # Step 7: Apply money effect and store
        if decision == "APPROVE":
            self.balances[account_id] -= amount
            internal_dest = None
            if ev_type == "TRANSFER" and event.get("rail") == "INTERNAL":
                cp_acc = event["counterparty"]["account_id"]
                self.balances[cp_acc] += amount
                internal_dest = cp_acc
            if db is not None:
                acc_rec = db.execute(
                    select(AccountRecord).where(
                        AccountRecord.session_id == self.session_id,
                        AccountRecord.account_id == account_id,
                    )
                ).scalar_one()
                acc_rec.available_balance = self.balances[account_id]
                if internal_dest:
                    cp_rec = db.execute(
                        select(AccountRecord).where(
                            AccountRecord.session_id == self.session_id,
                            AccountRecord.account_id == internal_dest,
                        )
                    ).scalar_one()
                    cp_rec.available_balance = self.balances[internal_dest]
                record_money_out_approve(db, self.session_id, seq, ev_type, account_id, amount, internal_dest)

        elif decision == "HOLD":
            self.balances[account_id] -= amount
            cp_id = event.get("counterparty", {}).get("account_id") if ev_type == "TRANSFER" else None
            self.open_holds[seq] = HoldRecord(
                seq=seq,
                account_id=account_id,
                amount=amount,
                event_type=ev_type,
                rail=event.get("rail"),
                counterparty_account_id=cp_id,
                status="OPEN",
            )
            if db is not None:
                acc_rec = db.execute(
                    select(AccountRecord).where(
                        AccountRecord.session_id == self.session_id,
                        AccountRecord.account_id == account_id,
                    )
                ).scalar_one()
                acc_rec.available_balance = self.balances[account_id]
                acc_rec.reserved_balance += amount
                db.add(
                    HoldRecordDB(
                        session_id=self.session_id,
                        seq=seq,
                        account_id=account_id,
                        amount=amount,
                        event_type=ev_type,
                        rail=event.get("rail"),
                        counterparty_account_id=cp_id,
                        status="OPEN",
                    )
                )
                record_hold_reserve(db, self.session_id, seq, ev_type, account_id, amount)

        balance_after = self.balances[account_id]
        self.history.append(HistoryEntry(seq=seq, ts=ts, event=event))

        facts_str = ", ".join(f"{k}={_format_fact_val(v)}" for k, v in facts.items())
        rules_str = ", ".join(matched_rules) if matched_rules else "default"
        reasons_str = ", ".join(reason_codes)
        explanation = f"{decision} by {rules_str} ({reasons_str})" + (
            f"; facts: {facts_str}." if facts_str else "."
        )
        risk_score = compute_deterministic_risk_score(decision, matched_rules, reason_codes)

        if db is not None:
            db.add(
                DecisionRecord(
                    session_id=self.session_id,
                    seq=seq,
                    event_type=ev_type,
                    account_id=account_id,
                    amount=amount,
                    decision=decision,
                    reason_codes_json=reason_codes,
                    matched_rules_json=matched_rules,
                    actions_json=actions,
                    balance_after=balance_after,
                    facts_json=facts,
                    ruleset_version=self.ruleset.version,
                    explanation=explanation,
                    risk_score=risk_score,
                )
            )

        return {
            "decision": decision,
            "reason_codes": reason_codes,
            "matched_rules": matched_rules,
            "actions": actions,
            "balance_after": balance_after,
            "facts": facts,
            "explanation": explanation,
        }

    def _apply_analyst_verdict(
        self,
        seq: int,
        ref_seq: int,
        verdict: str,
        analyst_id: str = "analyst",
        comment: str = "",
        db: Session | None = None,
    ) -> dict[str, Any]:
        """Apply an analyst verdict (either from ANALYST_VERDICT event or Investigation Console)."""
        ref_event = self.event_by_seq.get(ref_seq)
        if ref_event is not None and ref_event.get("type") == "TRANSFER" and verdict == "FRAUD":
            cp_acc = ref_event["counterparty"]["account_id"]
            if cp_acc not in self.confirmed_fraud_payees:
                self.confirmed_fraud_payees.add(cp_acc)
                if db is not None:
                    db.add(
                        ConfirmedFraudPayee(
                            session_id=self.session_id,
                            counterparty_account_id=cp_acc,
                            source_seq=ref_seq,
                        )
                    )

        if db is not None:
            db.add(
                AnalystVerdictRecord(
                    session_id=self.session_id,
                    ref_seq=ref_seq,
                    verdict=verdict,
                    analyst_id=analyst_id,
                    comment=comment,
                )
            )

        hold = self.open_holds.get(ref_seq)
        if hold is None or hold.status != "OPEN":
            return {"settled": False, "reason": "No open hold at ref_seq"}

        if verdict == "FRAUD":
            self.balances[hold.account_id] += hold.amount
            hold.status = "RESOLVED_FRAUD"
            if db is not None:
                acc_rec = db.execute(
                    select(AccountRecord).where(
                        AccountRecord.session_id == self.session_id,
                        AccountRecord.account_id == hold.account_id,
                    )
                ).scalar_one()
                acc_rec.available_balance = self.balances[hold.account_id]
                acc_rec.reserved_balance -= hold.amount
                hold_db = db.execute(
                    select(HoldRecordDB).where(
                        HoldRecordDB.session_id == self.session_id,
                        HoldRecordDB.seq == ref_seq,
                    )
                ).scalar_one()
                hold_db.status = "RESOLVED_FRAUD"
                hold_db.resolved_by = analyst_id
                hold_db.resolved_at = datetime.now(timezone.utc)
                record_hold_release_fraud(db, self.session_id, seq, ref_seq, hold.account_id, hold.amount)
            return {"settled": True, "resolution": "RELEASED_FRAUD", "amount": hold.amount}

        if verdict == "LEGIT":
            hold.status = "RESOLVED_LEGIT"
            internal_dest = None
            if (
                hold.event_type == "TRANSFER"
                and hold.rail == "INTERNAL"
                and hold.counterparty_account_id is not None
            ):
                self.balances[hold.counterparty_account_id] += hold.amount
                internal_dest = hold.counterparty_account_id

            if db is not None:
                acc_rec = db.execute(
                    select(AccountRecord).where(
                        AccountRecord.session_id == self.session_id,
                        AccountRecord.account_id == hold.account_id,
                    )
                ).scalar_one()
                acc_rec.reserved_balance -= hold.amount
                if internal_dest:
                    cp_rec = db.execute(
                        select(AccountRecord).where(
                            AccountRecord.session_id == self.session_id,
                            AccountRecord.account_id == internal_dest,
                        )
                    ).scalar_one()
                    cp_rec.available_balance = self.balances[internal_dest]
                hold_db = db.execute(
                    select(HoldRecordDB).where(
                        HoldRecordDB.session_id == self.session_id,
                        HoldRecordDB.seq == ref_seq,
                    )
                ).scalar_one()
                hold_db.status = "RESOLVED_LEGIT"
                hold_db.resolved_by = analyst_id
                hold_db.resolved_at = datetime.now(timezone.utc)
                record_hold_capture_legit(
                    db, self.session_id, seq, ref_seq, hold.event_type, hold.account_id, hold.amount, internal_dest
                )
            return {"settled": True, "resolution": "CAPTURED_LEGIT", "amount": hold.amount}

        return {"settled": False, "reason": "Unknown verdict"}
