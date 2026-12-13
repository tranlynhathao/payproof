-- The per-user limit on pending transfers counts them while holding the
-- user's row lock; this index keeps that count small however long the
-- user's history of executed and cancelled transfers grows.
CREATE INDEX transfers_pending_by_owner ON transfers (owner_id, expires_at) WHERE status = 'PENDING_APPROVAL';
