-- The address a request came from, so that failures against many accounts
-- (including unknown usernames, which have no user_id) can be attributed to
-- one source. NULL for events written before this migration.
ALTER TABLE audit_events ADD COLUMN source TEXT;
CREATE INDEX audit_events_source ON audit_events (source, id);
