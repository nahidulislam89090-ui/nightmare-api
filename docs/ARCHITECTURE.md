# Night Watch Pro — Technical Architecture & Accounting Semantics

## 1. System Architecture

Night Watch Pro preserves 100% compatibility with the Night Watch competition API (`GET /health`, `POST /decide`) while backing every session, decision, hold, and financial movement with PostgreSQL persistence, double-entry bookkeeping, RBAC security, observability, and an integrated Fraud Operations Web Console.

```
Clients / Grader ──► FastAPI + Security Middleware (Correlation ID, Size Limit, Rate Limit)
                         ├── POST /decide ──► Validator ──► SessionManager (OOO + Gap Timeout + Recovery)
                         │                                      └── NightLedger ──► RuleEngine + FeatureEngine
                         │                                              └── Double-Entry Accounting (PostgreSQL/SQLite)
                         ├── /api/v1/auth/*            (JWT HS256 + PBKDF2 + RBAC)
                         ├── /api/v1/dashboard/*       (KPIs, Search, Filters, Volume)
                         ├── /api/v1/investigations/*  (HOLD Queue, Case Evidence, Verdicts)
                         ├── /api/v1/rules/*           (Compile Diagnostics, Versioning, Rollback)
                         ├── /api/v1/graph/network     (Entity Relationship Graph)
                         ├── /api/v1/replay/run        (Non-Destructive Deterministic Replay)
                         ├── /api/v1/analytics/*       (Explainable Risk Profiles & Categories)
                         └── /metrics, /health/*       (Prometheus + Liveness/Readiness)
```

## 2. Entity Relationship (ER) Diagram

```mermaid
erDiagram
    sessions ||--o{ accounts : "has"
    sessions ||--o{ events : "contains"
    sessions ||--o{ idempotency_records : "tracks"
    sessions ||--o{ rulesets : "uses"
    sessions ||--o{ holds : "reserves"
    sessions ||--o{ decisions : "produces"
    sessions ||--o{ journal_transactions : "records"
    sessions ||--o{ analyst_verdicts : "receives"
    journal_transactions ||--|{ journal_entries : "balances"
```

## 3. Double-Entry Accounting Semantics

Every customer account `A` maintains two ledger sub-accounts plus a freeze flag:
- **`ACCT:<account_id>:AVAILABLE`**: Funds immediately spendable by the customer.
- **`ACCT:<account_id>:RESERVED`**: Funds temporarily held pending an analyst verdict (`HOLD`).
- **`is_frozen`**: Blocks all future money-out events (Step 2 `ACCOUNT_FROZEN`), while allowing money-in (`SALARY_CREDIT`, `REMITTANCE_IN`).

### Balanced Journal Entries (`SUM(DEBIT) == SUM(CREDIT)`)
| Event / Action | Debit (`DR`) | Credit (`CR`) |
|---|---|---|
| Opening Balance | `SYS:OPENING_EQUITY` | `ACCT:<id>:AVAILABLE` |
| `SALARY_CREDIT` / `REMITTANCE_IN` | `SYS:SALARY_SOURCE` / `SYS:REMITTANCE_SOURCE` | `ACCT:<id>:AVAILABLE` |
| Money-Out `APPROVE` (External) | `ACCT:<id>:AVAILABLE` | `SYS:*_CLEARING` |
| Money-Out `APPROVE` (`INTERNAL`) | `ACCT:<src>:AVAILABLE` | `ACCT:<dst>:AVAILABLE` |
| Money-Out `HOLD` | `ACCT:<id>:AVAILABLE` | `ACCT:<id>:RESERVED` |
| `ANALYST_VERDICT` = `FRAUD` (Release) | `ACCT:<id>:RESERVED` | `ACCT:<id>:AVAILABLE` |
| `ANALYST_VERDICT` = `LEGIT` (External) | `ACCT:<id>:RESERVED` | `SYS:*_CLEARING` |
| `ANALYST_VERDICT` = `LEGIT` (`INTERNAL`) | `ACCT:<src>:RESERVED` | `ACCT:<dst>:AVAILABLE` |

Reconciliation (`GET /api/v1/audit/reconcile/{session_id}`) verifies both `SUM(DEBIT) == SUM(CREDIT)` and that `available_balance` / `reserved_balance` match the net journal postings.

## 4. Non-Destructive Event Replay

`POST /api/v1/replay/run` instantiates a pure in-memory shadow `NightLedger` (`db=None`) from the session's `opening_balance` accounts and replays persisted `PROCESSED` events in `seq` order against any chosen `ruleset_id`. Original `decisions`, `accounts`, and `journal_entries` are never modified.
