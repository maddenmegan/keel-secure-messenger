-- New Recovery Envelope writes store the exact canonical KDF parameter bytes in BYTEA.
-- IMPORTANT: existing JSONB rows were already normalized by PostgreSQL. Converting
-- them with ::text preserves their current normalized representation, NOT the original
-- request bytes. Those legacy rows have no root_signature and remain unavailable to
-- the new restore endpoint until a client decrypts/rebuilds and root-signs a new envelope.
ALTER TABLE account_recovery_envelopes
    DROP CONSTRAINT account_recovery_envelopes_kdf_parameters_check;

ALTER TABLE account_recovery_envelopes
    ALTER COLUMN kdf_parameters TYPE bytea
    USING convert_to(kdf_parameters::text, 'UTF8');

ALTER TABLE account_recovery_envelopes
    ADD CONSTRAINT account_recovery_kdf_parameters_size_check
    CHECK (octet_length(kdf_parameters) BETWEEN 1 AND 1024);

ALTER TABLE account_recovery_envelopes
    ADD COLUMN root_signature bytea;

ALTER TABLE account_recovery_envelopes
    ADD CONSTRAINT account_recovery_root_signature_size_check
    CHECK (root_signature IS NULL OR octet_length(root_signature) = 64);
