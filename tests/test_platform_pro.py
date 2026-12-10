"""System-wide integration tests for Night Watch Pro (Phases 1-12)."""

import httpx
import pytest

from app.main import app, session_manager


def _cust(cid: str = "C-PRO") -> dict:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 500,
        "last_active_days": 1,
        "avg_monthly_out": 20000,
        "home_geo": "Dhaka",
    }


@pytest.mark.anyio
async def test_pro_platform_end_to_end() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Observability probes & UI
        assert (await client.get("/health/live")).status_code == 200
        assert (await client.get("/health/ready")).status_code == 200
        assert (await client.get("/")).status_code == 200

        # 2. Unauthenticated access to protected endpoints -> 401
        assert (await client.get("/api/v1/dashboard/summary")).status_code == 401

        # 3. Login as admin, analyst, and service
        admin_tok = (
            await client.post("/api/v1/auth/login", json={"username": "admin", "password": "NightWatchAdmin!2027"})
        ).json()["access_token"]
        analyst_tok = (
            await client.post("/api/v1/auth/login", json={"username": "analyst", "password": "NightWatchAnalyst!2027"})
        ).json()["access_token"]
        service_tok = (
            await client.post("/api/v1/auth/login", json={"username": "service", "password": "NightWatchService!2027"})
        ).json()["access_token"]

        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
        analyst_hdr = {"Authorization": f"Bearer {analyst_tok}"}
        service_hdr = {"Authorization": f"Bearer {service_tok}"}

        # RBAC check: service cannot access investigation queue -> 403
        assert (await client.get("/api/v1/investigations/queue", headers=service_hdr)).status_code == 403
        # RBAC check: analyst cannot create ruleset version -> 403
        assert (
            await client.post(
                "/api/v1/rules/versions",
                headers=analyst_hdr,
                json={"version": "R-X", "rules": []},
            )
        ).status_code == 403

        # 4. Run a session with HOLD + TRANSFER
        sid = "S-PRO-1"
        start = {
            "session_id": sid,
            "seq": 1,
            "ts": "2026-12-10T22:00:00+06:00",
            "received_at": "2026-12-10T22:00:00+06:00",
            "type": "SESSION_START",
            "config": {
                "night_start": "2026-12-10T22:00:00+06:00",
                "night_end": "2026-12-11T04:00:00+06:00",
                "hold_capacity_per_hour": 5,
                "gap_timeout_ms": 500,
                "accounts": [
                    {"account_id": "A-P1", "customer_id": "C-PRO", "balance": 50000},
                    {"account_id": "A-P2", "customer_id": "C-PRO2", "balance": 10000},
                ],
                "rules": {
                    "version": "R-PRO-1",
                    "default": {"decision": "APPROVE", "reason": "NONE"},
                    "rules": [
                        {
                            "id": "R-HOLD-HIGH",
                            "priority": 10,
                            "enabled": True,
                            "text": "If the amount is 20000 Taka or more, then hold it for the analysts as mule activity, and keep checking the rest.",
                        }
                    ],
                },
            },
        }
        assert (await client.post("/decide", json=start)).status_code == 200

        tr_hold = {
            "session_id": sid,
            "seq": 2,
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "type": "TRANSFER",
            "customer": _cust("C-PRO"),
            "account_id": "A-P1",
            "amount": 25000,
            "rail": "INTERNAL",
            "device_id": "D-PRO-1",
            "geo": "Dhaka",
            "counterparty": {
                "account_id": "A-P2",
                "bank": "Byte City Bank",
                "name": "Peer",
                "first_seen": None,
            },
        }
        r2 = await client.post("/decide", json=tr_hold)
        assert r2.status_code == 200 and r2.json()["decision"] == "HOLD"

        # 5. Simulate process restart (clear in-memory cache) & verify recovery!
        session_manager.clear_memory_cache()
        r2_dup = await client.post("/decide", json=tr_hold)
        assert r2_dup.status_code == 200 and r2_dup.json() == r2.json()

        bp = {
            "session_id": sid,
            "seq": 3,
            "ts": "2026-12-10T22:06:00+06:00",
            "received_at": "2026-12-10T22:06:00+06:00",
            "type": "BILL_PAY",
            "customer": _cust("C-PRO"),
            "account_id": "A-P1",
            "amount": 1000,
            "biller_category": "ELECTRICITY",
        }
        r3 = await client.post("/decide", json=bp)
        assert r3.status_code == 200 and r3.json()["balance_after"] == 24000

        # 6. Investigation Console: inspect & resolve HOLD as LEGIT
        queue = (await client.get("/api/v1/investigations/queue", headers=analyst_hdr)).json()
        assert any(q["session_id"] == sid and q["seq"] == 2 for q in queue)

        case = (await client.get(f"/api/v1/investigations/{sid}/2", headers=analyst_hdr)).json()
        assert case["hold_status"] == "OPEN"

        verdict_resp = await client.post(
            f"/api/v1/investigations/{sid}/2/verdict",
            headers=analyst_hdr,
            json={"verdict": "LEGIT", "comment": "Verified with customer"},
        )
        assert verdict_resp.status_code == 200 and verdict_resp.json()["resolution"] == "CAPTURED_LEGIT"

        # Duplicate verdict rejected (409)
        dup_verdict = await client.post(
            f"/api/v1/investigations/{sid}/2/verdict",
            headers=analyst_hdr,
            json={"verdict": "FRAUD", "comment": "Too late"},
        )
        assert dup_verdict.status_code == 409

        # 7. Double-Entry Ledger Reconciliation
        rec = (await client.get(f"/api/v1/audit/reconcile/{sid}", headers=analyst_hdr)).json()
        assert rec["journal_balanced"] is True
        assert rec["accounts_balanced"] is True
        assert rec["total_debits"] == rec["total_credits"]

        # 8. Rule Studio: compile diagnostics + create stricter ruleset + test + non-destructive replay
        diag = (
            await client.post(
                "/api/v1/rules/compile",
                headers=analyst_hdr,
                json={
                    "id": "R-STRICT",
                    "priority": 1,
                    "enabled": True,
                    "text": "If the amount is 500 Taka or more, then decline it as mule activity, and don't check any further rules.",
                },
            )
        ).json()
        assert diag["valid"] is True

        new_rs = (
            await client.post(
                "/api/v1/rules/versions",
                headers=admin_hdr,
                json={
                    "version": "R-STRICT-V2",
                    "rules": [
                        {
                            "id": "R-STRICT",
                            "priority": 1,
                            "enabled": True,
                            "text": "If the amount is 500 Taka or more, then decline it as mule activity, and don't check any further rules.",
                        }
                    ],
                },
            )
        ).json()
        rs_id = new_rs["id"]

        replay = (
            await client.post(
                "/api/v1/replay/run",
                headers=analyst_hdr,
                json={"session_id": sid, "ruleset_id": rs_id},
            )
        ).json()
        assert replay["decision_diffs"] >= 2  # seq 2 (HOLD->DECLINE) and seq 3 (APPROVE->DECLINE)

        # Verify replay did NOT mutate original ledger!
        rec_after = (await client.get(f"/api/v1/audit/reconcile/{sid}", headers=analyst_hdr)).json()
        assert rec_after == rec

        # 9. Graph, Analytics, Dashboard, Audit, Metrics
        graph = (await client.get(f"/api/v1/graph/network?session_id={sid}", headers=analyst_hdr)).json()
        assert len(graph["nodes"]) >= 3 and len(graph["edges"]) >= 2

        summary = (await client.get(f"/api/v1/dashboard/summary?session_id={sid}", headers=analyst_hdr)).json()
        assert summary["total_transactions"] == 2

        profiles = (await client.get("/api/v1/analytics/risk-profiles", headers=analyst_hdr)).json()
        assert len(profiles) >= 2

        audit = (await client.get("/api/v1/audit/logs", headers=admin_hdr)).json()
        assert len(audit) >= 3

        metrics_resp = await client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "nightwatch_http_requests_total" in metrics_resp.text
