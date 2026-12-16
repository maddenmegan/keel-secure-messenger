-- Short-lived, single-use challenges for account recovery on a new device.
-- The proposed public key is bound into the challenge before the identity-key
-- signature is checked; no recovery secret or private key is stored here.
CREATE TABLE account_recovery_challenges (
    id                  text PRIMARY KEY,
    account_id          text NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    proposed_device_id  text NOT NULL,
    signing_public_key  bytea NOT NULL CHECK (octet_length(signing_public_key) BETWEEN 80 AND 256),
    value               bytea NOT NULL CHECK (octet_length(value) = 32),
    expires_at           timestamptz NOT NULL,
    used_at              timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX account_recovery_challenges_expiry_idx
    ON account_recovery_challenges(expires_at);
