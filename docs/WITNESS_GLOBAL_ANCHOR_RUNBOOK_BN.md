# KEEL Global Transparency Anchor — Development Runbook

এই runbook development/test wiring-এর জন্য। এটি production deployment approval নয়। Production চালুর আগে KMS/HSM, independent failure domain, PostgreSQL acceptance, client integration, monitoring, recovery drill ও external security review দরকার।

## 1. Trust boundary

Anchor-এর জন্য আলাদা PostgreSQL database/cluster ব্যবহার করুন। Witness-এর একই database, একই runtime credential, একই privileged administrator বা একই backup destination-এ রাখবেন না। আলাদা service process হলেও একই database/administrator/backup failure domain থাকলে সেটি প্রকৃত independence নয়।

একটি প্রস্তাবিত role split:

- `keel_anchor_owner`: dedicated anchor database/schema migration ও object owner; application traffic-এর জন্য ব্যবহার নয়।
- `keel_anchor_runtime`: service login role; owner role-এর member হবে না, superuser হবে না, table owner হবে না।

Database creation ও role/password provisioning আপনার DBA-managed secure process-এ করতে হবে; secret command history বা source control-এ রাখবেন না।

## 2. PostgreSQL schema migration

PostgreSQL-tagged binary build করুন:

```bash
cd backend
go build -tags postgres -o ./bin/keel-anchor-migrate ./cmd/tree-anchor-migrate
```

Environment:

```bash
export KEEL_ENV=development   # production migration-এর ক্ষেত্রে production দিন
export KEEL_ANCHOR_MIGRATION_DATABASE_URL='postgres://...'
./bin/keel-anchor-migrate
```

URL `internal/database.ValidatePostgresURL` দিয়ে যাচাই হয়। Production mode-এ secure TLS configuration ছাড়া URL গ্রহণ করা হবে না। Migration command checksum-guarded schema `001_global_tree_anchor` তৈরি ও verify করবে। Schema mismatch হলে auto-repair করবে না।

Migration role দিয়ে schema তৈরি হওয়ার পর runtime role-কে ন্যূনতম grant দিন (নামগুলো আপনার provisioned role অনুযায়ী বদলান):

```sql
GRANT USAGE ON SCHEMA public TO keel_anchor_runtime;
GRANT SELECT, INSERT
  ON TABLE public.keel_global_tree_anchor_state TO keel_anchor_runtime;
GRANT UPDATE (tree_size, root_hash, tree_head_digest, witness_timestamp,
              witness_signature, anchor_sequence, anchored_at, receipt_signature)
  ON TABLE public.keel_global_tree_anchor_state TO keel_anchor_runtime;
GRANT SELECT, INSERT
  ON TABLE public.keel_global_tree_anchor_history TO keel_anchor_runtime;
GRANT SELECT
  ON TABLE public.keel_global_tree_anchor_schema_migrations TO keel_anchor_runtime;
```

Runtime role-কে state table-এ table-wide `UPDATE` দেবেন না; কেবল উপরের আটটি mutable head/receipt column-এ column-scoped `UPDATE` দিন। `singleton_id`, `log_id`, `witness_key_id`, `witness_public_key` ও `anchor_key_id` কখনো update করা যাবে না। History table-এর কোনো column-এ `UPDATE`, `DELETE`, `TRUNCATE`, `TRIGGER` privilege দেবেন না। Migration ledger-এ `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE` বা `TRIGGER` দেবেন না। State table-এও `DELETE`, `TRUNCATE`, `TRIGGER` দেবেন না। Runtime role-কে `public` schema-তে `CREATE` দেবেন না। Startup verifier table-wide UPDATE এবং কোনো immutable column update privilege পেলে fail closed করবে। Migration নিজে `PUBLIC` থেকে table grants ও `public` schema `CREATE` revoke করে; runtime role-কে explicit `USAGE` ও উপরের DML grants দিতে হবে।

Service startup-এ role পরীক্ষা হয়। Missing grant, superuser, table-owner/member relationship, schema `CREATE` বা অতিরিক্ত table privilege পেলে startup fail closed হবে।

## 3. Key material

### Witness public key

`KEEL_ANCHOR_WITNESS_PUBLIC_KEY`-এ Witness Ed25519 public key-এর base64url (padding ছাড়া) representation দিন। এটি 32 bytes decode হতে হবে। `KEEL_ANCHOR_WITNESS_KEY_ID` অবশ্যই সেই key থেকে derive করা ID হতে হবে।

### Anchor development signer

`KEEL_ANCHOR_SIGNING_KEY_FILE` একটি PKCS#8 PEM `PRIVATE KEY` file-এর path। এটি Ed25519 private key হতে হবে। File regular, non-symlink এবং group/other permission-বিহীন হতে হবে (`0600` recommended)। এই file-based signer development only; production KMS/HSM support না থাকায় service production mode reject করে।

Anchor key আলাদা Witness key হতে হবে। এক key দুই trust role-এ reuse করা যাবে না।

## 4. TLS/mTLS files

- `KEEL_ANCHOR_TLS_CERT_FILE`: Anchor server certificate chain PEM।
- `KEEL_ANCHOR_TLS_KEY_FILE`: সংশ্লিষ্ট server private key PEM; regular non-symlink, group/other permission ছাড়া।
- `KEEL_ANCHOR_CLIENT_CA_FILE`: Anchor server যে CA দিয়ে Witness client certificate verify করবে তার PEM bundle।
- `KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256`: অনুমোদিত Witness client leaf certificate-এর SHA-256 DER fingerprint; comma-separated 64-hex-character values।

TLS 1.3 ও mandatory verified client certificate চালু থাকে। Client certificate CA-validated হলেও exact fingerprint allowlist-এ না থাকলে 401 হবে। Certificate rotation-এর সময় allowlist update/restart ও coordinated client rollout এখনো manual; automated revocation/rotation নেই।

## 5. Development service start

```bash
cd backend
go build -tags postgres -o ./bin/keel-anchor ./cmd/tree-anchor

export KEEL_ENV=development
export KEEL_ANCHOR_DATABASE_URL='postgres://...'
export KEEL_ANCHOR_LOG_ID='your-witness-log-id'
export KEEL_ANCHOR_WITNESS_KEY_ID='derived-witness-key-id'
export KEEL_ANCHOR_WITNESS_PUBLIC_KEY='base64url-ed25519-public-key'
export KEEL_ANCHOR_SIGNING_KEY_FILE='/secure/dev/path/anchor-key.pem'
export KEEL_ANCHOR_TLS_CERT_FILE='/secure/tls/anchor-cert.pem'
export KEEL_ANCHOR_TLS_KEY_FILE='/secure/tls/anchor-key.pem'
export KEEL_ANCHOR_CLIENT_CA_FILE='/secure/tls/witness-client-ca.pem'
export KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256='64-hex-character-certificate-fingerprint'
export KEEL_ANCHOR_LISTEN_ADDR='127.0.0.1:8443'
./bin/keel-anchor
```

`KEEL_ANCHOR_DATABASE_URL` অবশ্যই migration DB-র dedicated runtime account দিয়ে connect করবে। DB-তে migration আগে চালানো থাকতে হবে। Server startup-এ schema checksum, runtime privileges, singleton lock, durable history audit ও current receipt verify হয়।

Default listen address numeric loopback। Non-loopback address কেবল isolated test network-এ explicit `KEEL_ANCHOR_DEV_ALLOW_REMOTE=1` দিয়ে খোলা যাবে; এটা internet exposure-এর অনুমতি নয়।

## 6. Runtime singleton and recovery

একই anchor DB-তে দ্বিতীয় service instance চালু হলে session advisory lock acquisition fail করবে। Runtime প্রতি ৫ সেকেন্ডে lock session পরীক্ষা করে; lock হারালে process বন্ধ হওয়ার error path নেয়। Database restore বা failover-এর পর নতুন instance চালুর আগে operator-কে নিশ্চিত করতে হবে যে পুরোনো instance fencing করা হয়েছে।

প্রতিটি startup-এ append-only audit history 256 row batch-এ verify হয়। History অনেক বড় হলে startup সময় বাড়তে পারে; configured 5-minute startup context অতিক্রম করলে service শুরু হবে না। এখনো checkpointed audit acceleration নেই।

Backup/restore drill-এর সময়:

1. সব Anchor runtime instance stop/fence করুন।
2. DB restore করুন; owner/runtime role ও schema checksum পরীক্ষা করুন।
3. পুরোনো Anchor public key ও Witness public key অপরিবর্তিত আছে নিশ্চিত করুন।
4. startup history audit সম্পূর্ণ পাস না করলে service expose করবেন না।
5. independent monitor-এর latest accepted receipt-এর সঙ্গে restored state তুলনা করুন। এই monitor/monitoring system এখনো project-এ built-in নয়।

## 7. API contract

- `GET /v1/anchor/ready`
- `GET /v1/anchor/current?log_id=<id>&key_id=<witness-key-id>`
- `GET /v1/anchor/current?log_id=<id>&key_id=<witness-key-id>&nonce=<base64url-32-byte-challenge>`
- `POST /v1/anchor/advance` — JSON: `expected`, `next`, `consistency_proof` (base64url hash nodes)

All endpoints require mTLS and exact client certificate fingerprint allowlisting. Current endpoint accepts an optional nonce because the Witness internal reconciliation interface also reads the durable current receipt without a challenge. Client-facing user proof endpoints are separately implemented on the Witness side and require a fresh client nonce.

## 8. Operational caveats

- এই service এখন `cmd/api`-তে `HTTPClient` দিয়ে wired নয়; manual isolated service start করলেই Witness এটি ব্যবহার করবে না।
- No automated certificate rotation/revocation, distributed rate limits, metrics/alerts, signed external audit export বা monitor gossip।
- Clock source trusted NTP/monitoring-এ যুক্ত করা operator-এর দায়িত্ব; local rollback detection trusted time service-এর বিকল্প নয়।
- Anchor key rotation protocol নেই।
- Live PostgreSQL acceptance ও recovery drill না হওয়া পর্যন্ত operational/production use অনুমোদিত নয়।
