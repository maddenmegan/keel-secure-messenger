-- Initial PostgreSQL schema for the durable repository.
-- The migration runner applies this file transactionally and records its checksum.

CREATE TABLE accounts (
    id              text PRIMARY KEY,
    username        text NOT NULL UNIQUE,
    identity_public_key bytea NOT NULL CHECK (octet_length(identity_public_key) BETWEEN 80 AND 256),
    created_at      timestamptz NOT NULL DEFAULT now(),
    disabled_at     timestamptz
);

CREATE TABLE devices (
    id                  text PRIMARY KEY,
    account_id          text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    signing_public_key  bytea NOT NULL CHECK (octet_length(signing_public_key) BETWEEN 80 AND 256),
    created_at          timestamptz NOT NULL DEFAULT now(),
    revoked_at          timestamptz,
    UNIQUE (account_id, id)
);
CREATE INDEX devices_account_active_idx ON devices(account_id) WHERE revoked_at IS NULL;

CREATE TABLE auth_challenges (
    id          text PRIMARY KEY,
    account_id  text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id   text NOT NULL,
    value       bytea NOT NULL CHECK (octet_length(value) = 32),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    FOREIGN KEY (account_id, device_id) REFERENCES devices(account_id, id) ON DELETE CASCADE
);
CREATE INDEX auth_challenges_expiry_idx ON auth_challenges(expires_at);

CREATE TABLE sessions (
    token_hash  bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    account_id  text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id   text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    FOREIGN KEY (account_id, device_id) REFERENCES devices(account_id, id) ON DELETE CASCADE
);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);

-- Mailbox rows contain opaque, client-encrypted bytes only. No plaintext column.
CREATE TABLE mailbox_messages (
    message_id              text PRIMARY KEY,
    sender_account_id       text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    sender_device_id        text NOT NULL,
    recipient_account_id    text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    recipient_device_id     text NOT NULL,
    ciphertext              bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 65536),
    sender_signature        bytea NOT NULL CHECK (octet_length(sender_signature) BETWEEN 8 AND 80),
    created_at              timestamptz NOT NULL DEFAULT now(),
    expires_at              timestamptz NOT NULL,
    FOREIGN KEY (sender_account_id, sender_device_id) REFERENCES devices(account_id, id) ON DELETE CASCADE,
    FOREIGN KEY (recipient_account_id, recipient_device_id) REFERENCES devices(account_id, id) ON DELETE CASCADE
);
CREATE INDEX mailbox_recipient_device_created_idx
    ON mailbox_messages(recipient_account_id, recipient_device_id, created_at, message_id);
CREATE INDEX mailbox_expiry_idx ON mailbox_messages(expires_at);

-- Production account discovery should add verified identifiers via a separate
-- table with encrypted value + keyed lookup digest; raw phone numbers must never
-- be used as the account primary key or written to ordinary application logs.
