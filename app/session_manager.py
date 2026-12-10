"""Database-backed session manager with OOO ordering, gap timeout, idempotency, and restart recovery."""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    EventRecord,
    IdempotencyRecord,
    RulesetRecord,
    SessionRecord,
)
from app.db.session import db_session
from app.ledger import NightLedger, serialize_compiled_ruleset
from app.models import ApiError, CompiledRuleset, StoredResponse
from app.rule_compiler import compile_ruleset
from app.validator import validate_session_accounts


def _hash_payload(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SessionContext:
    """Isolated async context for a single simulated night (session_id)."""

    def __init__(self, gap_timeout_ms: int, ledger: NightLedger) -> None:
        self.gap_timeout_ms = gap_timeout_ms
        self.ledger = ledger
        self.cond = asyncio.Condition()
        self.next_expected_seq: int = 1
        self.stored_responses: dict[int, StoredResponse] = {}
        self.pending_payloads: dict[int, dict[str, Any]] = {}
        self.gap_deadlines: dict[int, float] = {}


class SessionManager:
    """Manages all active night sessions concurrently with PostgreSQL/SQLite persistence."""

    def __init__(self) -> None:
        self._sessions: dict[str, SessionContext] = {}
        self._global_lock = asyncio.Lock()

    def clear_memory_cache(self) -> None:
        """Clear in-memory session cache (simulates process restart for recovery testing)."""
        self._sessions.clear()

    def _recover_session_from_db(self, session_id: str) -> SessionContext | None:
        with db_session() as db:
            srec = db.get(SessionRecord, session_id)
            if srec is None:
                return None

            ledger = NightLedger.recover_from_db(db, srec)
            ctx = SessionContext(gap_timeout_ms=srec.gap_timeout_ms, ledger=ledger)
            ctx.next_expected_seq = srec.next_expected_seq

            idem_rows = db.execute(
                select(IdempotencyRecord).where(IdempotencyRecord.session_id == session_id)
            ).scalars().all()
            ev_map = {
                e.seq: e.payload_json
                for e in db.execute(select(EventRecord).where(EventRecord.session_id == session_id)).scalars().all()
            }
            for row in idem_rows:
                ctx.stored_responses[row.seq] = StoredResponse(
                    status_code=row.status_code,
                    body=row.response_json,
                    payload=ev_map.get(row.seq, {}),
                )
            return ctx

    async def get_or_recover_session(self, session_id: str) -> SessionContext | None:
        async with self._global_lock:
            ctx = self._sessions.get(session_id)
            if ctx is not None:
                return ctx
            recovered = self._recover_session_from_db(session_id)
            if recovered is not None:
                self._sessions[session_id] = recovered
            return recovered

    async def handle_event(self, event: dict[str, Any], ts: datetime) -> tuple[int, dict[str, Any]]:
        session_id: str = event["session_id"]
        seq: int = int(event["seq"])
        ev_type: str = event["type"]

        if ev_type == "SESSION_START":
            return await self._handle_session_start(session_id, seq, event, ts)

        ctx = await self.get_or_recover_session(session_id)
        if ctx is None:
            raise ApiError(400, "UNKNOWN_SESSION")

        validate_session_accounts(event, ctx.ledger.known_accounts)

        async with ctx.cond:
            # 1. Duplicate check
            if seq in ctx.stored_responses:
                stored = ctx.stored_responses[seq]
                if stored.payload == event:
                    return stored.status_code, stored.body
                raise ApiError(409, "PAYLOAD_MISMATCH")

            # 2. Stale seq check (skipped after gap timeout)
            if seq < ctx.next_expected_seq:
                raise ApiError(409, "STALE_SEQ")

            # 3. Concurrent duplicate for same pending seq
            if seq in ctx.pending_payloads:
                if ctx.pending_payloads[seq] != event:
                    raise ApiError(409, "PAYLOAD_MISMATCH")
                while seq not in ctx.stored_responses:
                    await ctx.cond.wait()
                stored = ctx.stored_responses[seq]
                return stored.status_code, stored.body

            # 4. Register as pending and wait for turn
            ctx.pending_payloads[seq] = event
            loop = asyncio.get_running_loop()

            try:
                while seq > ctx.next_expected_seq:
                    now = loop.time()
                    missing = ctx.next_expected_seq
                    if missing not in ctx.pending_payloads and missing not in ctx.gap_deadlines:
                        ctx.gap_deadlines[missing] = now + (ctx.gap_timeout_ms / 1000.0)

                    for m in range(ctx.next_expected_seq, seq):
                        if m not in ctx.pending_payloads and m not in ctx.gap_deadlines:
                            ctx.gap_deadlines[m] = now + (ctx.gap_timeout_ms / 1000.0)

                    deadline = ctx.gap_deadlines.get(missing)
                    if deadline is None:
                        await ctx.cond.wait()
                    else:
                        remaining = deadline - now
                        if remaining <= 0:
                            ctx.gap_deadlines.pop(missing, None)
                            ctx.next_expected_seq += 1
                            with db_session() as db:
                                srec = db.get(SessionRecord, session_id)
                                if srec is not None:
                                    srec.next_expected_seq = ctx.next_expected_seq
                            ctx.cond.notify_all()
                        else:
                            try:
                                await asyncio.wait_for(ctx.cond.wait(), timeout=remaining)
                            except asyncio.TimeoutError:
                                pass

                # Now seq == ctx.next_expected_seq: execute & persist atomically
                status_code, body = self._execute_and_persist(ctx, event, ts)
                ctx.stored_responses[seq] = StoredResponse(
                    status_code=status_code,
                    body=body,
                    payload=event,
                )
                ctx.gap_deadlines.pop(seq, None)
                ctx.next_expected_seq += 1
                ctx.cond.notify_all()
                return status_code, body
            finally:
                ctx.pending_payloads.pop(seq, None)

    async def _handle_session_start(
        self,
        session_id: str,
        seq: int,
        event: dict[str, Any],
        ts: datetime,
    ) -> tuple[int, dict[str, Any]]:
        async with self._global_lock:
            existing = self._sessions.get(session_id)
            if existing is None:
                existing = self._recover_session_from_db(session_id)
                if existing is not None:
                    self._sessions[session_id] = existing

            if existing is not None:
                if seq in existing.stored_responses:
                    stored = existing.stored_responses[seq]
                    if stored.payload == event:
                        return stored.status_code, stored.body
                raise ApiError(409, "PAYLOAD_MISMATCH")

            cfg = event["config"]
            rules_dict = cfg["rules"]
            compilation_failed = False
            try:
                ruleset = compile_ruleset(rules_dict)
            except ApiError:
                compilation_failed = True
                default_obj = rules_dict.get("default", {}) if isinstance(rules_dict, dict) else {}
                ruleset = CompiledRuleset(
                    version=str(rules_dict.get("version", "")) if isinstance(rules_dict, dict) else "",
                    default_decision=str(default_obj.get("decision", "APPROVE")),
                    default_reason=str(default_obj.get("reason", "NONE")),
                    rules=[],
                )

            ledger = NightLedger(
                session_id=session_id,
                accounts=cfg["accounts"],
                hold_capacity_per_hour=int(cfg["hold_capacity_per_hour"]),
                ruleset=ruleset,
            )
            ctx = SessionContext(gap_timeout_ms=int(cfg["gap_timeout_ms"]), ledger=ledger)

            with db_session() as db:
                srec = SessionRecord(
                    session_id=session_id,
                    night_start=cfg["night_start"],
                    night_end=cfg["night_end"],
                    hold_capacity_per_hour=int(cfg["hold_capacity_per_hour"]),
                    gap_timeout_ms=int(cfg["gap_timeout_ms"]),
                    next_expected_seq=seq + 1,
                    status="ACTIVE",
                    expires_at=datetime.now(timezone.utc) + timedelta(hours=72),
                )
                db.add(srec)
                db.flush()

                ledger.persist_initial_accounts(db, cfg["accounts"])

                db.add(
                    RulesetRecord(
                        session_id=session_id,
                        version=ruleset.version,
                        default_decision=ruleset.default_decision,
                        default_reason=ruleset.default_reason,
                        is_active=True,
                        source_json=rules_dict,
                        compiled_json=serialize_compiled_ruleset(ruleset),
                        created_by="SESSION_START",
                    )
                )

                if compilation_failed:
                    status_code = 422
                    body: dict[str, Any] = {"error": "COMPILATION_FAILED"}
                    db.add(
                        EventRecord(
                            session_id=session_id,
                            seq=seq,
                            event_type="SESSION_START",
                            ts=event["ts"],
                            received_at=event["received_at"],
                            payload_json=event,
                            status="FAILED_422",
                        )
                    )
                else:
                    status_code = 200
                    body = ledger.process_event(event, ts, db=db)

                db.add(
                    IdempotencyRecord(
                        session_id=session_id,
                        seq=seq,
                        payload_hash=_hash_payload(event),
                        status_code=status_code,
                        response_json=body,
                    )
                )

            ctx.stored_responses[seq] = StoredResponse(
                status_code=status_code,
                body=body,
                payload=event,
            )
            ctx.next_expected_seq = seq + 1
            self._sessions[session_id] = ctx
            return status_code, body

    def _execute_and_persist(
        self,
        ctx: SessionContext,
        event: dict[str, Any],
        ts: datetime,
    ) -> tuple[int, dict[str, Any]]:
        seq = int(event["seq"])
        session_id = ctx.ledger.session_id

        with db_session() as db:
            if event["type"] == "RULES_UPDATE":
                try:
                    new_ruleset = compile_ruleset(event["rules"])
                    ctx.ledger.ruleset = new_ruleset
                    # Deactivate old session rulesets, insert new active one
                    old_rulesets = db.execute(
                        select(RulesetRecord).where(
                            RulesetRecord.session_id == session_id,
                            RulesetRecord.is_active.is_(True),
                        )
                    ).scalars().all()
                    for old in old_rulesets:
                        old.is_active = False
                    db.add(
                        RulesetRecord(
                            session_id=session_id,
                            version=new_ruleset.version,
                            default_decision=new_ruleset.default_decision,
                            default_reason=new_ruleset.default_reason,
                            is_active=True,
                            source_json=event["rules"],
                            compiled_json=serialize_compiled_ruleset(new_ruleset),
                            created_by="RULES_UPDATE",
                        )
                    )
                    status_code = 200
                    body = ctx.ledger.process_event(event, ts, db=db)
                except ApiError:
                    status_code = 422
                    body = {"error": "COMPILATION_FAILED"}
                    db.add(
                        EventRecord(
                            session_id=session_id,
                            seq=seq,
                            event_type="RULES_UPDATE",
                            ts=event["ts"],
                            received_at=event["received_at"],
                            payload_json=event,
                            status="FAILED_422",
                        )
                    )
            else:
                status_code = 200
                body = ctx.ledger.process_event(event, ts, db=db)

            srec = db.get(SessionRecord, session_id)
            if srec is not None:
                srec.next_expected_seq = seq + 1

            db.add(
                IdempotencyRecord(
                    session_id=session_id,
                    seq=seq,
                    payload_hash=_hash_payload(event),
                    status_code=status_code,
                    response_json=body,
                )
            )
            return status_code, body
