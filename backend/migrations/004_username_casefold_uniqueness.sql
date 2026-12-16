-- Usernames are case-insensitive identifiers at the API boundary. Enforce the
-- same uniqueness rule in PostgreSQL so a future code path or direct writer
-- cannot create Alice/alice accounts that resolve to the same sign-in handle.
CREATE UNIQUE INDEX accounts_username_lower_unique
    ON accounts (lower(username));
