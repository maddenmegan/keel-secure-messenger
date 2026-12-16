# KEEL Witness development service — runbook (11 December 2026)

এই runbook local/disposable development PostgreSQL এবং controlled development network-এর জন্য। এটি production deployment guide নয়। `cmd/witness` ইচ্ছাকৃতভাবে `KEEL_ENV=production` প্রত্যাখ্যান করে।

## 1. Build

Backend directory থেকে:

```bash
cd backend
go build -tags postgres -o ./bin/keel-witness-migrate ./cmd/witness-migrate
go build -tags postgres -o ./bin/keel-witness ./cmd/witness
```

এই build-এর জন্য actual `github.com/lib/pq` dependency প্রয়োজন। Repository-এর `go.mod`/`go.sum` পরিবর্তন করে placeholder driver ব্যবহার করা যাবে না।

## 2. Database separation

Witness-এর dedicated database রাখতে হবে; primary API, Account Anchor, Global Tree Anchor বা Enrollment Authority database reuse করা যাবে না। দুইটি database role রাখুন:

- schema-owner/migration role — শুধু migration command-এর জন্য.
- `keel_witness_runtime`-এর মতো non-owner, non-superuser role — service-এর জন্য.

Schema-owner URL `KEEL_WITNESS_MIGRATION_DATABASE_URL`-এ দিয়ে migration চালান:

```bash
KEEL_ENV=development \
KEEL_WITNESS_MIGRATION_DATABASE_URL='postgres://MIGRATION_USER:REDACTED@127.0.0.1:5432/keel_witness_test?sslmode=disable' \
./bin/keel-witness-migrate
```

Production/staging-ধাঁচের TLS PostgreSQL-এ certificate verification সক্রিয় রাখুন; `sslmode=disable` কেবল loopback disposable development database-এর জন্য।

## 3. Runtime role grants

Dedicated Witness database-এর **database owner বা superuser** দিয়ে database-level ACL ঠিক করুন; এটি schema-owner migration role থেকে আলাদা হতে পারে। এরপর migration-owner দিয়ে runtime role তৈরি ও table/column grant দিন। নিচের SQL permission-গুলো বর্তমান schema v1–v4-এর জন্য; migration-এর পরে service startup নিজেই এগুলো verify করে।

```sql
CREATE ROLE keel_witness_runtime LOGIN PASSWORD 'REPLACE_WITH_LONG_RANDOM_SECRET'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
GRANT CONNECT ON DATABASE keel_witness TO keel_witness_runtime;
-- PostgreSQL সাধারণত PUBLIC-কে TEMPORARY দেয়। Witness runtime-এর জন্য এটি নিষিদ্ধ।
REVOKE TEMPORARY ON DATABASE keel_witness FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO keel_witness_runtime;

GRANT SELECT, INSERT ON TABLE public.keel_witness_accounts TO keel_witness_runtime;
GRANT UPDATE (last_envelope_version, last_payload_digest, updated_at)
  ON TABLE public.keel_witness_accounts TO keel_witness_runtime;

GRANT SELECT, INSERT ON TABLE public.keel_witness_events TO keel_witness_runtime;
GRANT USAGE ON SEQUENCE public.keel_witness_events_event_sequence_seq TO keel_witness_runtime;

GRANT SELECT, INSERT ON TABLE public.keel_witness_merkle_state TO keel_witness_runtime;
GRANT UPDATE (tree_size, root_hash, updated_at)
  ON TABLE public.keel_witness_merkle_state TO keel_witness_runtime;
GRANT SELECT, INSERT ON TABLE public.keel_witness_merkle_leaves TO keel_witness_runtime;
GRANT SELECT, INSERT ON TABLE public.keel_witness_merkle_nodes TO keel_witness_runtime;
GRANT SELECT, INSERT, DELETE ON TABLE public.keel_witness_merkle_frontier TO keel_witness_runtime;
GRANT SELECT, INSERT ON TABLE public.keel_witness_merkle_heads TO keel_witness_runtime;
GRANT SELECT, INSERT ON TABLE public.keel_witness_instance TO keel_witness_runtime;

GRANT SELECT, INSERT ON TABLE public.keel_witness_issuer_trust_state TO keel_witness_runtime;
GRANT UPDATE (bundle_version, bundle_digest, updated_at)
  ON TABLE public.keel_witness_issuer_trust_state TO keel_witness_runtime;
GRANT SELECT, INSERT ON TABLE public.keel_witness_issuer_trust_history TO keel_witness_runtime;
GRANT SELECT ON TABLE public.keel_witness_schema_migrations TO keel_witness_runtime;
```

`keel_witness_runtime`-কে table/schema owner membership, `CREATE`, `TEMPORARY`, table-wide `UPDATE`, `DELETE`, `TRUNCATE`, trigger privilege বা migration ledger write দেওয়া যাবে না। PostgreSQL-এর নতুন database-এ `TEMPORARY` privilege সাধারণত `PUBLIC`-এর কাছ থেকে inherited হয়; তাই dedicated Witness database-এ উপরের `REVOKE TEMPORARY ON DATABASE keel_witness FROM PUBLIC` আবশ্যক। এটি অন্য database-কে প্রভাবিত করে না। Public schema-তে inherited broad grants থাকলে আগে সেগুলো revoke/clean up করতে হবে; startup verifier কোনো broad permission থাকলে fail closed করবে। Database schema migration role-এর দখলে থাকবে।

Runtime database URL `KEEL_WITNESS_DATABASE_URL`-এ দিন। Pool setting-এর `KEEL_WITNESS_DB_MAX_OPEN_CONNS` 2 বা তার বেশি; কারণ একটি session connection singleton advisory lock ধরে রাখে।

## 4. Key and certificate material

Development Witness signing key: Ed25519 PKCS#8 PEM `PRIVATE KEY`, regular non-symlink file, group/other permission শূন্য (উদাহরণ `0600`).

Offline Enrollment Authority trust-root **public** key: 32-byte Ed25519 public key-এর unpadded base64url string. Root private key Witness-এ রাখা যাবে না। Trust bundle হলো root-signed JSON, maximum 1 MiB, duplicate-key/unknown-field-free.

Trust bundle fields:

```json
{
  "protocol_version": 1,
  "issuer_id": "YOUR_ISSUER_ID",
  "witness_id": "YOUR_WITNESS_ID",
  "bundle_version": 1,
  "previous_bundle_sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "issued_at_unix": 1790000000,
  "expires_at_unix": 1790003600,
  "keys": [
    {
      "key_id": "DERIVED_ISSUER_KEY_ID",
      "public_key": "BASE64URL_ED25519_PUBLIC_KEY",
      "not_before_unix": 1790000000,
      "not_after_unix": 1790003600
    }
  ],
  "root_signature": "OFFLINE_ROOT_SIGNATURE_BASE64URL"
}
```

এটি কেবল field-shape উদাহরণ; `key_id`, timestamp, previous digest ও root signature অবশ্যই বাস্তব bundle-generation protocol অনুযায়ী সঠিকভাবে তৈরি করতে হবে। Placeholder values দিয়ে service start হবে না।

প্রতিটি external Anchor-এর জন্য server CA, Witness client certificate এবং matching private key আলাদা configure করুন। Private keys regular, non-symlink এবং group/other permission-বিহীন হতে হবে। Witness listener-এর জন্য server certificate/key ও API client CA প্রয়োজন।

## 5. Environment variables

| Variable | Purpose |
|---|---|
| `KEEL_ENV` | অবশ্যই `development` |
| `KEEL_WITNESS_LISTEN_ADDR` | Default `127.0.0.1:8445`; non-loopback হলে explicit dev opt-in লাগে |
| `KEEL_WITNESS_DEV_ALLOW_REMOTE` | Controlled dev network-এ non-loopback binding-এর জন্য `1` |
| `KEEL_WITNESS_DATABASE_URL` | Dedicated Witness PostgreSQL, non-owner runtime user |
| `KEEL_WITNESS_DB_MAX_OPEN_CONNS` | অন্তত `2` |
| `KEEL_WITNESS_DB_MAX_IDLE_CONNS` | Optional idle pool limit |
| `KEEL_WITNESS_LOG_ID` | Single immutable Witness log identity |
| `KEEL_WITNESS_SIGNING_KEY_FILE` | Development Witness Ed25519 PKCS#8 private key |
| `KEEL_WITNESS_ISSUER_ID`, `KEEL_WITNESS_ID` | Issuer/Witness scope |
| `KEEL_WITNESS_ISSUER_TRUST_ROOT_PUBLIC_KEY` | Offline root Ed25519 public key, base64url |
| `KEEL_WITNESS_ISSUER_TRUST_BUNDLE_FILE` | Root-signed issuer trust bundle JSON |
| `KEEL_WITNESS_ACCOUNT_ANCHOR_URL` | Account Anchor HTTPS base URL |
| `KEEL_WITNESS_TREE_ANCHOR_URL` | Global Tree Anchor HTTPS base URL |
| `KEEL_WITNESS_TREE_ANCHOR_PUBLIC_KEY` | Pinned global Anchor Ed25519 public key, base64url |
| `KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE` | Account Anchor server CA |
| `KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE` / `_MTLS_KEY_FILE` | Witness client identity to Account Anchor |
| `KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE` | Global Tree Anchor server CA |
| `KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE` / `_MTLS_KEY_FILE` | Witness client identity to Global Anchor |
| `KEEL_WITNESS_TLS_CERT_FILE` / `_TLS_KEY_FILE` | Witness listener server certificate/key |
| `KEEL_WITNESS_CLIENT_CA_FILE` | CA bundle used to validate API client certificates |
| `KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256` | Comma-separated exact API leaf-certificate SHA-256 fingerprints |

The API client must use `KEEL_WITNESS_URL`, `KEEL_WITNESS_TLS_CA_FILE`, `KEEL_WITNESS_MTLS_CERT_FILE`, `KEEL_WITNESS_MTLS_KEY_FILE`. Add the SHA-256 fingerprint of that exact leaf certificate to the Witness allowlist.

## 6. Start and check

Set all variables from secure files/secrets management, then run:

```bash
./bin/keel-witness
```

Liveness: `GET /healthz`. Dependency readiness: `GET /readyz`. Both require the configured mutual TLS identity. The readiness check covers database ping, current issuer trust high-water mark, Account Anchor, Global Anchor and singleton lock. Full schema/trust history/Merkle audit runs at startup, not on each readiness probe.

## 7. Current non-production restrictions

- `cmd/witness` rejects production mode.
- Development PKCS#8 signer is not KMS/HSM.
- Trust state lives in Witness PostgreSQL; backup rollback needs an independently administered anti-rollback anchor.
- In-memory Anchor implementations are for tests only; runtime requires the two HTTPS Anchor URLs.
- No production monitoring/gossip or split-view monitoring exists.
- PostgreSQL live acceptance was not run in the current environment.
