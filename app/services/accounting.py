"""Double-entry bookkeeping engine and ledger reconciliation (Phase 2)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import AccountRecord, JournalEntry, JournalTransaction


def _clearing_account(event_type: str) -> str:
    return {
        "TRANSFER": "SYS:EXTERNAL_CLEARING",
        "MFS_CASHOUT": "SYS:MFS_CLEARING",
        "CARD_TXN": "SYS:MERCHANT_CLEARING",
        "BILL_PAY": "SYS:BILLER_CLEARING",
        "SALARY_CREDIT": "SYS:SALARY_SOURCE",
        "REMITTANCE_IN": "SYS:REMITTANCE_SOURCE",
    }.get(event_type, "SYS:EXTERNAL_CLEARING")


def post_journal_transaction(
    db: Session,
    session_id: str,
    seq: int,
    tx_type: str,
    description: str,
    legs: list[tuple[str, str, int]],
) -> JournalTransaction:
    """Create an immutable, balanced double-entry journal transaction.

    `legs` is a list of `(ledger_account, entry_side ['DEBIT'|'CREDIT'], amount)`.
    Raises ValueError if debits != credits or any amount <= 0.
    """
    if not legs:
        raise ValueError("Journal transaction must have at least two legs")

    total_debit = sum(amt for _, side, amt in legs if side == "DEBIT")
    total_credit = sum(amt for _, side, amt in legs if side == "CREDIT")
    if total_debit <= 0 or total_debit != total_credit:
        raise ValueError(f"Unbalanced journal transaction: debit={total_debit}, credit={total_credit}")

    jtx = JournalTransaction(
        session_id=session_id,
        seq=seq,
        tx_type=tx_type,
        description=description,
    )
    db.add(jtx)
    db.flush()

    for ledger_acct, side, amt in legs:
        if side not in ("DEBIT", "CREDIT") or amt <= 0:
            raise ValueError(f"Invalid journal leg: {ledger_acct} {side} {amt}")
        db.add(
            JournalEntry(
                tx_id=jtx.id,
                session_id=session_id,
                ledger_account=ledger_acct,
                entry_side=side,
                amount=amt,
            )
        )
    return jtx


def record_opening_balance(db: Session, session_id: str, account_id: str, opening_balance: int) -> None:
    if opening_balance <= 0:
        return
    post_journal_transaction(
        db=db,
        session_id=session_id,
        seq=1,
        tx_type="OPENING_BALANCE",
        description=f"Opening balance for {account_id}",
        legs=[
            ("SYS:OPENING_EQUITY", "DEBIT", opening_balance),
            (f"ACCT:{account_id}:AVAILABLE", "CREDIT", opening_balance),
        ],
    )


def record_money_in(db: Session, session_id: str, seq: int, event_type: str, account_id: str, amount: int) -> None:
    src = _clearing_account(event_type)
    post_journal_transaction(
        db=db,
        session_id=session_id,
        seq=seq,
        tx_type=event_type,
        description=f"{event_type} credit to {account_id}",
        legs=[
            (src, "DEBIT", amount),
            (f"ACCT:{account_id}:AVAILABLE", "CREDIT", amount),
        ],
    )


def record_money_out_approve(
    db: Session,
    session_id: str,
    seq: int,
    event_type: str,
    account_id: str,
    amount: int,
    internal_dest_account: str | None = None,
) -> None:
    dst = f"ACCT:{internal_dest_account}:AVAILABLE" if internal_dest_account else _clearing_account(event_type)
    post_journal_transaction(
        db=db,
        session_id=session_id,
        seq=seq,
        tx_type=f"{event_type}_APPROVE",
        description=f"Approved {event_type} from {account_id} to {dst}",
        legs=[
            (f"ACCT:{account_id}:AVAILABLE", "DEBIT", amount),
            (dst, "CREDIT", amount),
        ],
    )


def record_hold_reserve(db: Session, session_id: str, seq: int, event_type: str, account_id: str, amount: int) -> None:
    post_journal_transaction(
        db=db,
        session_id=session_id,
        seq=seq,
        tx_type=f"{event_type}_HOLD",
        description=f"Hold reservation on {account_id} for seq {seq}",
        legs=[
            (f"ACCT:{account_id}:AVAILABLE", "DEBIT", amount),
            (f"ACCT:{account_id}:RESERVED", "CREDIT", amount),
        ],
    )


def record_hold_release_fraud(
    db: Session,
    session_id: str,
    seq: int,
    ref_seq: int,
    account_id: str,
    amount: int,
) -> None:
    post_journal_transaction(
        db=db,
        session_id=session_id,
        seq=seq,
        tx_type="HOLD_RELEASE_FRAUD",
        description=f"Release hold seq {ref_seq} (FRAUD) back to {account_id}",
        legs=[
            (f"ACCT:{account_id}:RESERVED", "DEBIT", amount),
            (f"ACCT:{account_id}:AVAILABLE", "CREDIT", amount),
        ],
    )


def record_hold_capture_legit(
    db: Session,
    session_id: str,
    seq: int,
    ref_seq: int,
    event_type: str,
    account_id: str,
    amount: int,
    internal_dest_account: str | None = None,
) -> None:
    dst = f"ACCT:{internal_dest_account}:AVAILABLE" if internal_dest_account else _clearing_account(event_type)
    post_journal_transaction(
        db=db,
        session_id=session_id,
        seq=seq,
        tx_type="HOLD_CAPTURE_LEGIT",
        description=f"Capture hold seq {ref_seq} (LEGIT) from {account_id} to {dst}",
        legs=[
            (f"ACCT:{account_id}:RESERVED", "DEBIT", amount),
            (dst, "CREDIT", amount),
        ],
    )


def reconcile_session(db: Session, session_id: str) -> dict[str, Any]:
    """Verify double-entry balance and account state consistency for a session."""
    total_debits = db.execute(
        select(func.coalesce(func.sum(JournalEntry.amount), 0)).where(
            JournalEntry.session_id == session_id,
            JournalEntry.entry_side == "DEBIT",
        )
    ).scalar_one()
    total_credits = db.execute(
        select(func.coalesce(func.sum(JournalEntry.amount), 0)).where(
            JournalEntry.session_id == session_id,
            JournalEntry.entry_side == "CREDIT",
        )
    ).scalar_one()

    accounts = db.execute(
        select(AccountRecord).where(AccountRecord.session_id == session_id)
    ).scalars().all()

    account_checks = []
    all_accounts_balanced = True
    for acc in accounts:
        avail_cr = db.execute(
            select(func.coalesce(func.sum(JournalEntry.amount), 0)).where(
                JournalEntry.session_id == session_id,
                JournalEntry.ledger_account == f"ACCT:{acc.account_id}:AVAILABLE",
                JournalEntry.entry_side == "CREDIT",
            )
        ).scalar_one()
        avail_dr = db.execute(
            select(func.coalesce(func.sum(JournalEntry.amount), 0)).where(
                JournalEntry.session_id == session_id,
                JournalEntry.ledger_account == f"ACCT:{acc.account_id}:AVAILABLE",
                JournalEntry.entry_side == "DEBIT",
            )
        ).scalar_one()
        res_cr = db.execute(
            select(func.coalesce(func.sum(JournalEntry.amount), 0)).where(
                JournalEntry.session_id == session_id,
                JournalEntry.ledger_account == f"ACCT:{acc.account_id}:RESERVED",
                JournalEntry.entry_side == "CREDIT",
            )
        ).scalar_one()
        res_dr = db.execute(
            select(func.coalesce(func.sum(JournalEntry.amount), 0)).where(
                JournalEntry.session_id == session_id,
                JournalEntry.ledger_account == f"ACCT:{acc.account_id}:RESERVED",
                JournalEntry.entry_side == "DEBIT",
            )
        ).scalar_one()

        expected_avail = int(avail_cr) - int(avail_dr)
        expected_res = int(res_cr) - int(res_dr)
        matches = (expected_avail == acc.available_balance) and (expected_res == acc.reserved_balance)
        if not matches:
            all_accounts_balanced = False
        account_checks.append({
            "account_id": acc.account_id,
            "available_balance": acc.available_balance,
            "journal_available": expected_avail,
            "reserved_balance": acc.reserved_balance,
            "journal_reserved": expected_res,
            "is_frozen": acc.is_frozen,
            "balanced": matches,
        })

    return {
        "session_id": session_id,
        "total_debits": int(total_debits),
        "total_credits": int(total_credits),
        "journal_balanced": int(total_debits) == int(total_credits),
        "accounts_balanced": all_accounts_balanced,
        "accounts": account_checks,
    }
