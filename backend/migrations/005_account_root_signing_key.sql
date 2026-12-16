-- Root recovery authority is distinct from the first device's P-256 identity key.
-- Legacy accounts remain NULL and cannot use root-authorized recovery until migrated
-- through a separately authenticated enrollment process.
ALTER TABLE accounts
    ADD COLUMN root_signing_public_key bytea;

ALTER TABLE accounts
    ADD CONSTRAINT accounts_root_signing_public_key_size_check
    CHECK (root_signing_public_key IS NULL OR octet_length(root_signing_public_key) = 32);
