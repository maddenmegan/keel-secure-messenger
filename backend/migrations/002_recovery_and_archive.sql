-- KEEL account recovery and encrypted personal archive schema.
-- This migration defines reviewed recovery and archive storage structures.
-- The server stores only encrypted key envelopes and opaque ciphertext objects.
-- Never add plaintext recovery keys, object names, captions or message bodies.
-- The migration runner applies the current pending batch in one transaction.


-- A recovery envelope wraps an account root key for a user-held recovery secret.
-- The secret and unwrapped root key must never reach the backend.
CREATE TABLE account_recovery_envelopes (
    account_id          text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    key_version         integer NOT NULL CHECK (key_version > 0),
    envelope_suite      text NOT NULL CHECK (length(envelope_suite) BETWEEN 1 AND 96),
    kdf_suite           text NOT NULL CHECK (length(kdf_suite) BETWEEN 1 AND 96),
    kdf_parameters      jsonb NOT NULL CHECK (jsonb_typeof(kdf_parameters) = 'object'),
    kdf_salt            bytea NOT NULL CHECK (octet_length(kdf_salt) BETWEEN 16 AND 64),
    nonce               bytea NOT NULL CHECK (octet_length(nonce) BETWEEN 12 AND 32),
    wrapped_root_key    bytea NOT NULL CHECK (octet_length(wrapped_root_key) BETWEEN 32 AND 4096),
    created_at          timestamptz NOT NULL DEFAULT now(),
    retired_at          timestamptz,
    PRIMARY KEY (account_id, key_version),
    CHECK (retired_at IS NULL OR retired_at >= created_at)
);
CREATE UNIQUE INDEX account_recovery_one_active_idx
    ON account_recovery_envelopes(account_id)
    WHERE retired_at IS NULL;

-- Each authorized device gets its own envelope; device private keys are never
-- copied from one device to another.
CREATE TABLE account_device_key_envelopes (
    account_id          text NOT NULL,
    device_id           text NOT NULL,
    key_version         integer NOT NULL CHECK (key_version > 0),
    envelope_suite      text NOT NULL CHECK (length(envelope_suite) BETWEEN 1 AND 96),
    wrapped_root_key    bytea NOT NULL CHECK (octet_length(wrapped_root_key) BETWEEN 32 AND 4096),
    created_at          timestamptz NOT NULL DEFAULT now(),
    retired_at          timestamptz,
    PRIMARY KEY (account_id, device_id, key_version),
    FOREIGN KEY (account_id, device_id)
        REFERENCES devices(account_id, id) ON DELETE CASCADE,
    CHECK (retired_at IS NULL OR retired_at >= created_at)
);
CREATE INDEX account_device_key_envelopes_active_idx
    ON account_device_key_envelopes(account_id, device_id)
    WHERE retired_at IS NULL;

-- Account-level quota. Updates must be made in a transaction with SELECT FOR
-- UPDATE; reserved_bytes prevents concurrent uploads exceeding quota.
CREATE TABLE account_storage_usage (
    account_id          text PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    plan_code           text NOT NULL DEFAULT 'free',
    quota_bytes         bigint NOT NULL CHECK (quota_bytes >= 0),
    committed_bytes     bigint NOT NULL DEFAULT 0 CHECK (committed_bytes >= 0),
    reserved_bytes      bigint NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CHECK (committed_bytes <= quota_bytes AND reserved_bytes <= quota_bytes - committed_bytes)
);

-- Binary content is stored outside PostgreSQL in S3-compatible object storage.
-- storage_key is random opaque data; it must not encode a user or filename.
CREATE TABLE archive_objects (
    id                  text PRIMARY KEY,
    account_id          text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    storage_key         text NOT NULL UNIQUE,
    format_version      integer NOT NULL CHECK (format_version > 0),
    ciphertext_size     bigint NOT NULL CHECK (ciphertext_size > 0),
    ciphertext_sha256   bytea NOT NULL CHECK (octet_length(ciphertext_sha256) = 32),
    state               text NOT NULL CHECK (state IN ('reserved', 'uploading', 'committed', 'quarantined', 'delete_pending', 'deleted')),
    created_at          timestamptz NOT NULL DEFAULT now(),
    committed_at        timestamptz,
    delete_after        timestamptz,
    deleted_at          timestamptz,
    UNIQUE (account_id, id),
    CHECK (committed_at IS NULL OR committed_at >= created_at),
    CHECK (deleted_at IS NULL OR deleted_at >= created_at)
);
CREATE INDEX archive_objects_account_state_idx
    ON archive_objects(account_id, state, created_at DESC);
CREATE INDEX archive_objects_gc_idx
    ON archive_objects(delete_after)
    WHERE state IN ('quarantined', 'delete_pending');

-- Replica state is recorded per provider/failure domain. A committed archive
-- object must satisfy the service's currently configured replica policy.
CREATE TABLE archive_object_replicas (
    object_id               text NOT NULL REFERENCES archive_objects(id) ON DELETE CASCADE,
    provider_code           text NOT NULL CHECK (length(provider_code) BETWEEN 2 AND 48),
    region_code             text NOT NULL CHECK (length(region_code) BETWEEN 2 AND 64),
    provider_object_version text,
    replica_state           text NOT NULL CHECK (replica_state IN ('pending', 'verified', 'failed', 'delete_pending', 'deleted')),
    replica_sha256          bytea CHECK (replica_sha256 IS NULL OR octet_length(replica_sha256) = 32),
    verified_at             timestamptz,
    last_error_code         text,
    updated_at              timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (object_id, provider_code, region_code),
    CHECK ((replica_state <> 'verified') OR (replica_sha256 IS NOT NULL AND verified_at IS NOT NULL))
);
CREATE INDEX archive_object_replicas_state_idx
    ON archive_object_replicas(replica_state, updated_at);

-- Encrypted manifests describe snapshot membership. The manifest bytes are an
-- archive_objects row; the server cannot see filenames or object relationships
-- beyond the object IDs explicitly referenced here.
CREATE TABLE archive_snapshots (
    id                  text PRIMARY KEY,
    account_id          text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_by_device   text NOT NULL,
    sequence_no         bigint NOT NULL CHECK (sequence_no > 0),
    parent_snapshot_id  text,
    manifest_object_id  text NOT NULL,
    snapshot_kind       text NOT NULL CHECK (snapshot_kind IN ('full', 'incremental')),
    format_version      integer NOT NULL CHECK (format_version > 0),
    state               text NOT NULL CHECK (state IN ('building', 'committed', 'superseded', 'delete_pending', 'deleted')),
    created_at          timestamptz NOT NULL DEFAULT now(),
    committed_at        timestamptz,
    retain_until        timestamptz,
    UNIQUE (account_id, id),
    UNIQUE (account_id, sequence_no),
    FOREIGN KEY (account_id, created_by_device)
        REFERENCES devices(account_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, parent_snapshot_id)
        REFERENCES archive_snapshots(account_id, id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (account_id, manifest_object_id)
        REFERENCES archive_objects(account_id, id) ON DELETE RESTRICT,
    CHECK (parent_snapshot_id IS NULL OR parent_snapshot_id <> id),
    CHECK (committed_at IS NULL OR committed_at >= created_at)
);
CREATE INDEX archive_snapshots_latest_idx
    ON archive_snapshots(account_id, sequence_no DESC)
    WHERE state = 'committed';

CREATE TABLE archive_snapshot_objects (
    account_id      text NOT NULL,
    snapshot_id     text NOT NULL,
    object_id       text NOT NULL,
    PRIMARY KEY (snapshot_id, object_id),
    FOREIGN KEY (account_id, snapshot_id)
        REFERENCES archive_snapshots(account_id, id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, object_id)
        REFERENCES archive_objects(account_id, id) ON DELETE RESTRICT
);
CREATE INDEX archive_snapshot_objects_object_idx
    ON archive_snapshot_objects(account_id, object_id);

-- Short-lived upload reservations are one-object scoped. Store a token hash,
-- never a raw presigned URL or provider credential.
CREATE TABLE archive_upload_sessions (
    id                  text PRIMARY KEY,
    account_id          text NOT NULL,
    object_id           text NOT NULL,
    upload_token_hash   bytea NOT NULL UNIQUE CHECK (octet_length(upload_token_hash) = 32),
    expected_size       bigint NOT NULL CHECK (expected_size > 0),
    expected_sha256     bytea NOT NULL CHECK (octet_length(expected_sha256) = 32),
    state               text NOT NULL CHECK (state IN ('issued', 'uploading', 'completed', 'expired', 'aborted')),
    expires_at          timestamptz NOT NULL,
    completed_at        timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (account_id, object_id)
        REFERENCES archive_objects(account_id, id) ON DELETE CASCADE,
    CHECK (completed_at IS NULL OR completed_at >= created_at)
);
CREATE INDEX archive_upload_sessions_expiry_idx
    ON archive_upload_sessions(expires_at)
    WHERE state IN ('issued', 'uploading');

-- Minimal accounting ledger: no filenames or plaintext content in the ledger.
CREATE TABLE storage_usage_events (
    id                  bigserial PRIMARY KEY,
    account_id          text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    object_id           text,
    event_type          text NOT NULL CHECK (event_type IN ('reserve', 'commit', 'release', 'delete', 'replica_repair', 'quota_change')),
    committed_delta     bigint NOT NULL DEFAULT 0,
    reserved_delta      bigint NOT NULL DEFAULT 0,
    created_at          timestamptz NOT NULL DEFAULT now()
    -- object_id is an opaque historical reference, intentionally not a hard FK:
    -- usage events must remain auditable after object garbage collection.
);
CREATE INDEX storage_usage_events_account_time_idx
    ON storage_usage_events(account_id, created_at DESC);

-- Recovery audit is deliberately metadata-light. Never log recovery secrets,
-- decrypted material, contact lists, IP addresses or user-entered filenames here.
CREATE TABLE archive_recovery_events (
    id                  bigserial PRIMARY KEY,
    account_id          text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id           text,
    event_type          text NOT NULL CHECK (event_type IN ('recovery_started', 'recovery_completed', 'recovery_failed', 'device_enrolled', 'device_revoked', 'key_rotated', 'export_requested', 'export_completed')),
    outcome_code        text,
    created_at          timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (account_id, device_id)
        REFERENCES devices(account_id, id) ON DELETE CASCADE
);
CREATE INDEX archive_recovery_events_account_time_idx
    ON archive_recovery_events(account_id, created_at DESC);

