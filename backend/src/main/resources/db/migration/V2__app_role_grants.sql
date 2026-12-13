-- The application connects as payproof_app, which owns nothing and cannot
-- change the schema. The ledger and the audit trail are append-only for it.
-- The role is created outside the migrations (db/init/01-roles.sh).

GRANT USAGE ON SCHEMA payproof TO payproof_app;

GRANT SELECT, INSERT, UPDATE ON users, accounts, devices, transfers, approval_challenges TO payproof_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON api_tokens, idempotency_records TO payproof_app;
GRANT SELECT, INSERT ON ledger_entries, audit_events TO payproof_app;

GRANT USAGE ON ALL SEQUENCES IN SCHEMA payproof TO payproof_app;
