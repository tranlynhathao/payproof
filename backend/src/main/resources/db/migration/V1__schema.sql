-- PayProof schema. Money is an integer number of VND (no fractions).
-- The constraints below are the last line of defence for the financial
-- invariants; the application enforces them first (docs/SECURITY_DESIGN.md).

CREATE TABLE users (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9_]{2,31}$'),
    display_name  TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 80 AND display_name !~ '[[:cntrl:]]'),
    password_hash TEXT NOT NULL,
    failed_logins INT NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
    locked_until  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL
);

CREATE TABLE accounts (
    id         UUID PRIMARY KEY,
    number     TEXT NOT NULL UNIQUE CHECK (number ~ '^[0-9]{4}-[0-9]{4}$'),
    owner_id   BIGINT NOT NULL REFERENCES users (id),
    currency   TEXT NOT NULL CHECK (currency = 'VND'),
    balance    BIGINT NOT NULL CHECK (balance >= 0),
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX accounts_owner ON accounts (owner_id);

-- Only the SHA-256 of a bearer token is stored.
CREATE TABLE api_tokens (
    token_hash BYTEA PRIMARY KEY CHECK (length(token_hash) = 32),
    user_id    BIGINT NOT NULL REFERENCES users (id),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);

-- Approval keys: ECDSA P-256 public keys (SubjectPublicKeyInfo, DER).
CREATE TABLE devices (
    id         UUID PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users (id),
    label      TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 40 AND label !~ '[[:cntrl:]]'),
    public_key BYTEA NOT NULL CHECK (length(public_key) <= 200),
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX devices_user ON devices (user_id);

CREATE TABLE transfers (
    id                    UUID PRIMARY KEY,
    owner_id              BIGINT NOT NULL REFERENCES users (id),
    source_id             UUID NOT NULL REFERENCES accounts (id),
    destination_id        UUID NOT NULL REFERENCES accounts (id),
    amount                BIGINT NOT NULL CHECK (amount > 0),
    currency              TEXT NOT NULL CHECK (currency = 'VND'),
    memo                  TEXT NOT NULL DEFAULT '' CHECK (length(memo) <= 140 AND memo !~ '[[:cntrl:]]'),
    status                TEXT NOT NULL CHECK (status IN ('PENDING_APPROVAL', 'EXECUTED', 'FAILED', 'CANCELLED', 'EXPIRED')),
    version               INT NOT NULL CHECK (version >= 1),
    failure_reason        TEXT,
    approved_device_id    UUID REFERENCES devices (id),
    approval_challenge_id UUID,
    created_at            TIMESTAMPTZ NOT NULL,
    updated_at            TIMESTAMPTZ NOT NULL,
    expires_at            TIMESTAMPTZ NOT NULL,
    executed_at           TIMESTAMPTZ,
    CHECK (source_id <> destination_id),
    -- EXECUTED if and only if the approval that executed it is recorded
    CHECK ((status = 'EXECUTED') = (executed_at IS NOT NULL AND approved_device_id IS NOT NULL AND approval_challenge_id IS NOT NULL))
);
CREATE INDEX transfers_owner ON transfers (owner_id, created_at DESC);

CREATE TABLE approval_challenges (
    id               UUID PRIMARY KEY,
    transfer_id      UUID NOT NULL REFERENCES transfers (id),
    transfer_version INT NOT NULL,
    nonce            BYTEA NOT NULL CHECK (length(nonce) = 32),
    created_at       TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    failed_attempts  INT NOT NULL DEFAULT 0,
    closed_at        TIMESTAMPTZ,
    close_reason     TEXT CHECK (close_reason IN ('USED', 'SUPERSEDED', 'TRANSFER_CHANGED', 'TOO_MANY_FAILURES', 'TRANSFER_CLOSED')),
    CHECK ((closed_at IS NULL) = (close_reason IS NULL))
);
CREATE INDEX approval_challenges_transfer ON approval_challenges (transfer_id);
-- A transfer can be authorized by at most one challenge, ever.
CREATE UNIQUE INDEX approval_challenges_one_used ON approval_challenges (transfer_id) WHERE close_reason = 'USED';

ALTER TABLE transfers
    ADD CONSTRAINT transfers_approval_challenge_fk FOREIGN KEY (approval_challenge_id) REFERENCES approval_challenges (id);

-- Every balance change is a ledger entry; balance = sum of the account's entries.
CREATE TABLE ledger_entries (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id    UUID NOT NULL REFERENCES accounts (id),
    transfer_id   UUID REFERENCES transfers (id),
    kind          TEXT NOT NULL CHECK (kind IN ('OPENING', 'DEBIT', 'CREDIT')),
    amount        BIGINT NOT NULL CHECK (amount <> 0),
    balance_after BIGINT NOT NULL CHECK (balance_after >= 0),
    created_at    TIMESTAMPTZ NOT NULL,
    CHECK ((kind = 'OPENING') = (transfer_id IS NULL)),
    CHECK ((kind = 'DEBIT') = (amount < 0))
);
-- A transfer can move money on an account at most once.
CREATE UNIQUE INDEX ledger_entries_once_per_transfer ON ledger_entries (transfer_id, account_id) WHERE transfer_id IS NOT NULL;
CREATE INDEX ledger_entries_account ON ledger_entries (account_id, id);

-- Stored outcome of a request made with an Idempotency-Key, per user.
CREATE TABLE idempotency_records (
    user_id         BIGINT NOT NULL REFERENCES users (id),
    idem_key        TEXT NOT NULL,
    operation       TEXT NOT NULL,
    request_hash    BYTEA NOT NULL,
    response_status INT,
    response_body   TEXT,
    created_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, idem_key)
);

CREATE TABLE audit_events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL,
    request_id  TEXT,
    user_id     BIGINT,
    action      TEXT NOT NULL,
    outcome     TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'DENIED', 'REJECTED')),
    reason      TEXT,
    transfer_id UUID
);
CREATE INDEX audit_events_user ON audit_events (user_id, id);
