<<<<<<< HEAD
# Night Watch Pro — Fraud Detection & Investigation Platform

username: admin
password: NightWatchAdmin!2027

Comprehensive, persistent, double-entry-ledger-backed **Fraud Detection & Investigation Platform** built on the Night Watch Real-Time Rule Engine.

## Key Capabilities
- **100% Competition API Compatibility**: `GET /health` and `POST /decide` with all 15 event types, out-of-order sequencing (`gap_timeout_ms`), idempotency, strict `400`/`409`/`422` validation, and deterministic natural-language rule compilation (`Rule Language §1.7 & §2`).
- **Durable Persistence & Recovery**: SQLAlchemy 2.x ORM + Alembic migrations (`PostgreSQL 16` in Docker Compose, `SQLite` for zero-config local dev) with automatic session recovery across restarts.
- **Double-Entry Financial Ledger**: Immutable `journal_transactions` and `journal_entries` enforcing `SUM(DEBIT) == SUM(CREDIT)` across opening balances, credits, debits, `HOLD` reservations, `FRAUD` releases, `LEGIT` captures, and `INTERNAL` transfers, plus live reconciliation (`/api/v1/audit/reconcile/{session_id}`).
- **API Security & RBAC**: JWT (`HS256`) + PBKDF2-SHA256 password hashing + `X-API-Key` support, role-based access control (`ADMIN`, `ANALYST`, `SERVICE`), request size limits, sliding-window rate limiting, correlation IDs, security headers, and audit logging.
- **Fraud Operations Web Console (`GET /`)**:
  - **Monitoring Dashboard**: Live KPIs, transaction volume chart, searchable/filterable transaction stream, account balances & freeze status.
  - **Investigation Console**: Open `HOLD` queue, evidence & `facts` inspector, `FRAUD`/`LEGIT` verdict submission with comments.
  - **Rule Studio**: Live English rule compiler with AST diagnostics, version history, activate, and rollback.
  - **Fraud Network Graph**: Interactive SVG entity-relationship graph of customers, accounts, counterparties, devices, and confirmed fraudsters.
  - **Event Replay**: Non-destructive deterministic replay across ruleset versions with decision diffing.
  - **Risk Analytics & Audit**: Account risk profiles, fraud category breakdown, double-entry reconciliation, and audit trail.
- **Observability**: `GET /health`, `GET /health/live`, `GET /health/ready`, `GET /metrics` (Prometheus format).

## Quick Start (Local)

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --host 0.0.0.0 --port 8000
```
Open:
- Web Console: `http://localhost:8000/`
- Swagger / OpenAPI Docs: `http://localhost:8000/docs`
- Prometheus Metrics: `http://localhost:8000/metrics`

### Default Dev Credentials (seeded on first startup; override via `.env`)
- **ADMIN**: `admin` / `NightWatchAdmin!2027`
- **ANALYST**: `analyst` / `NightWatchAnalyst!2027`
- **SERVICE**: `service` / `NightWatchService!2027`

## Docker Compose Deployment (PostgreSQL 16 + Redis 7 + API)
```bash
docker compose up --build -d
```

## Database Migrations (Alembic)
```bash
alembic upgrade head
```

## Running Tests
```bash
python -m pytest -v
```
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the ER diagram, accounting semantics, and system design.
=======
# nightmare-api
>>>>>>> 6be6f6b74a1329904a5f43f920f77c2e18c00717
