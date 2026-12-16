# KEEL — পাঁচটি process-এর mTLS acceptance gate

তারিখ: ১২ ডিসেম্বর ২০২৬  
অবস্থা: **Readiness ও signed bootstrap/retry probe source-এ wired; বাস্তব process/database execution এখনো হয়নি।**  
পরিধি: Enrollment Authority, Witness, API, Account Anchor ও Global Tree Anchor-কে পৃথক OS process-এ চালিয়ে চারটি service-to-service mTLS edge এবং readiness chain যাচাই করা।

এই নথি development/test acceptance-এর জন্য। এটি production approval, full enrollment transaction, PostgreSQL crash recovery বা external security audit-এর বিকল্প নয়।

## 1. Harness কী করে

`tools/run-mtls-process-gate.sh` পাঁচটি binary `-tags postgres` দিয়ে build করে এবং নিচের dependency order-এ পৃথক child process হিসেবে চালায়:

1. Account Anchor
2. Global Tree Anchor
3. Enrollment Authority
4. Witness
5. API

এরপর API-এর `GET /readyz` যাচাই হয়। API readiness check Enrollment Authority ও Witness-কে call করে; Witness readiness check দুই Anchor-কে call করে। ফলে একটি সফল API readiness response চারটি network edge পরীক্ষা করে:

| Caller | Server | ব্যবহৃত পরিচয় |
|---|---|---|
| API | Enrollment Authority | API → EA client certificate |
| API | Witness | API → Witness client certificate |
| Witness | Account Anchor | Witness → Account Anchor client certificate |
| Witness | Global Tree Anchor | Witness → Global Anchor client certificate |

Harness অতিরিক্তভাবে build/start-এর আগে ছয়টি client certificate/private-key pair মিলিয়ে দেখে, চারটি positive caller certificate-এর fingerprint সংশ্লিষ্ট allowlist-এ আছে কি না যাচাই করে, এবং দুটি negative identity চারটি receiving allowlist থেকে বাদ আছে কি না নিশ্চিত করে। এরপর চারটি listener-এ (ক) client certificate অনুপস্থিত, (খ) সংশ্লিষ্ট client CA-তে trusted কিন্তু configured SHA-256 fingerprint allowlist-এ নেই এমন certificate, এবং (গ) TLS 1.2-only client প্রত্যাখ্যাত হয় কি না পরীক্ষা করে।

সফলতা মানে: পাঁচটি process উঠেছে, চারটি outbound mTLS readiness edge সফল, বাস্তব `/v2/accounts/bootstrap` request-এ প্রথমবার `201 created` এবং একই idempotency/proof দিয়ে retry-তে `200 already_created` এসেছে, এবং negative TLS checks প্রত্যাখ্যাত হয়েছে। Bootstrap probe ephemeral P-256 identity/signing key ও Ed25519 account-root key নিজে তৈরি করে; private key কোনো file, log বা output-এ লেখে না। এতে recovery flow, certificate expiry/rotation/revocation, database failover বা production signer পরীক্ষা হয় না।

## 2. Database prerequisite

প্রতিটি stateful service-এর আলাদা disposable PostgreSQL database থাকতে হবে:

- Enrollment Authority: `*_test` database
- Witness: `*_test` database
- Account Anchor: `*_test` database
- Global Tree Anchor: `*_test` database

চারটি database URL-ই loopback (`127.0.0.1` অথবা `localhost`) হতে হবে, database name `_test` দিয়ে শেষ হতে হবে, এবং চারটি database ও runtime username আলাদা হতে হবে। প্রতিটি URL runtime login role-এর হবে; superuser বা schema-owner role দিয়ে service process চালানো যাবে না।

প্রতিটি database-এ dedicated migration-owner এবং আলাদা runtime role ব্যবহার করতে হবে। Repository-তে `tools/provision-mtls-test-databases.sh` এখন এই setup reproducible করে: এটি চারটি fixed `*_test` database ও পৃথক login role তৈরি করে, PostgreSQL-tagged migration চালায়, integration test-এ assert করা column/table/sequence grants প্রয়োগ করে এবং migration-owner role-গুলোকে `NOLOGIN` করে দেয়। Witness runtime role-কে `TEMPORARY` privilege দেওয়া হয় না।

Admin connection URI-তে password রাখা যাবে না: command-line argument process listing-এ দেখা যেতে পারে। লোকাল interactive run-এ provisioner নিজেই password prompt করে (input দেখা যায় না); shell environment-এ password export করার দরকার নেই। Non-interactive CI-তে `PGPASSWORD` runner secret হিসেবে দেওয়া যায়; provisioner শুরুতেই সেটি unset করে। এরপর password-টি সরাসরি pipe দিয়ে mode-0600 temporary `PGPASSFILE`-এ লেখা হয়—কোনো intermediate plaintext file বা command-line password থাকে না। `psql` ও অন্য child process-এ `PGPASSWORD` পাঠানো হয় না। Password file mode-0700 private temporary directory-তে থাকে এবং script exit-এ মুছে যায়। `.pgpass`-এর প্রথম চারটি matching field-এ `*` wildcard ব্যবহার করা হয় না; এমন database/user value provisioner প্রত্যাখ্যান করে।

PostgreSQL নিজেই `PGPASSWORD` environment variable-কে security কারণে নিরুৎসাহিত করে, কারণ কিছু operating system-এ process environment অন্য local user দেখতে পারে; password file ব্যবহার করার পরামর্শ দেয়। Unix-এ password file group/world access থেকে বন্ধ রাখতে হয় (mode `0600`), আর password-এ `:` বা `\` থাকলে escape করতে হয়।

Provisioner existing database বা role overwrite করে না। আংশিক setup ব্যর্থ হলে শুধু ওই invocation-এ তৈরি করা object cleanup করে; সফল setup-এর database নিজে থেকে delete করে না। Migration-owner credentials কেবল migration run-এর সময় ব্যবহার হয় এবং runtime overlay-তে লেখা হয় না। Output overlay-তে শুধু চারটি restricted runtime database URL থাকে; file mode `0600`।

Local loopback PostgreSQL superuser ব্যবহার করুন (যেমন নিজের disposable test instance-এর `postgres` role)। Provisioner শুধু role/database create করে না—migration-owner-এর নামে schema তৈরি ও তাদের object-এ runtime grant প্রয়োগ করে; তাই কেবল `CREATEROLE`/`CREATEDB` permission যথেষ্ট নয়:

```bash
python3 tools/generate-mtls-test-fixtures.py /secure-test/keel-mtls-fixtures
bash tools/provision-mtls-test-databases.sh \
  'postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable' \
  /secure-test/keel-mtls-runtime-databases.env
```

তারপর PKI fixture environment file-এর সঙ্গে runtime overlay-টি gate-এ দিন। Provisioner নিজেই migration binary build ও run করে; আলাদা manual schema migration দরকার নেই:

```bash
bash tools/run-mtls-process-gate.sh \
  /secure-test/keel-mtls-fixtures/keel-mtls-test.env \
  /secure-test/keel-mtls-runtime-databases.env
```

Provisioner-এর contract check চালাতে `python3 tools/test_mtls_db_provisioner.py`। এটি shell syntax, CLI contract, unique role/database naming এবং least-privilege ACL contract পরীক্ষা করে; বাস্তব database migration বা service execution নয়। Harness নিজে database create/drop, migration বা role grant করে না এবং কোনো database মুছে দেয় না।

প্রাসঙ্গিক নির্দেশিকা:

- `docs/ENROLLMENT_AUTHORITY_HTTP_RUNBOOK_BN.md`
- `docs/WITNESS_SERVICE_RUNBOOK_BN.md`
- `docs/WITNESS_GLOBAL_ANCHOR_RUNBOOK_BN.md`
- Account Anchor-এর service/runbook ও `docs/MILESTONE_08K_ACCOUNT_ANCHOR_BN.md`

## 3. Certificate layout

Certificate chain-গুলো test-only CA দিয়ে তৈরি হবে। প্রত্যেক server certificate-এ server listener URL-এর সঙ্গে মেলা SAN থাকতে হবে (default harness address-এর জন্য `IP:127.0.0.1`) এবং `serverAuth` EKU থাকতে হবে। Client certificate-এ `clientAuth` EKU থাকতে হবে। Harness কোনো certificate নিজে তৈরি করে না।

প্রস্তাবিত পৃথক identity:

- API → Enrollment Authority: একটি API/EA client certificate
- API → Witness: একটি API/Witness client certificate
- Witness → Account Anchor: একটি Witness/Account client certificate
- Witness → Global Tree Anchor: একটি Witness/Tree client certificate

Negative fingerprint check-এর জন্য আরও দুটি certificate দিন:

- `KEEL_TEST_UNPINNED_API_CERT_FILE` / `KEEL_TEST_UNPINNED_API_KEY_FILE`: EA ও Witness-এর client CA-তে trusted, কিন্তু দুই allowlist-এ অনুপস্থিত।
- `KEEL_TEST_UNPINNED_WITNESS_CERT_FILE` / `KEEL_TEST_UNPINNED_WITNESS_KEY_FILE`: Account ও Global Anchor-এর client CA-তে trusted, কিন্তু দুই allowlist-এ অনুপস্থিত।

উপরের API negative identity-টি EA ও Witness উভয়ের client CA-তে trusted হতে হবে; Witness negative identity-টি দুই Anchor-এর client CA-তে trusted হতে হবে। তা না হলে ওই negative test শুধু CA rejection পরীক্ষা করবে, fingerprint allowlist rejection নয়।

সব server listener TLS 1.3 এবং mandatory client certificate ব্যবহার করবে। API নিজে development-only loopback HTTP listener; চারটি service-to-service edge-ই mTLS।

### 3.1 Disposable test fixture generator (recommended)

উপরের CA, leaf certificate, private key, fingerprint allowlist এবং Ed25519 trust-bundle হাতে বানানোর বদলে local disposable fixture একবারে তৈরি করা যায়। Repository root থেকে এমন একটি নতুন output path দিন, যেটি আগে থেকে নেই:

```bash
python3 tools/generate-mtls-test-fixtures.py /tmp/keel-mtls-fixtures
```

Generator OpenSSL, Python 3 এবং Ed25519 support ব্যবহার করে। এটি তিনটি আলাদা CA তৈরি করে: shared server CA, API-client CA এবং Witness-client CA। চারটি server certificate-এ `IP:127.0.0.1` SAN ও `serverAuth` থাকে; ছয়টি client certificate-এ `clientAuth` থাকে। Positive client certificate-গুলোর fingerprint সংশ্লিষ্ট allowlist-এ যায়; unpinned negative certificate-গুলো CA-trusted থাকে কিন্তু allowlist-এ যায় না। Generator service signer key, offline-root-signed issuer trust bundle এবং mode `0600` environment file-ও তৈরি করে।

Output-এর `private/` directory mode `0700`, private key files mode `0600`; `keel-mtls-test.env`-ও mode `0600`। Generator existing output path overwrite করে না। Generated environment file-এ database URL placeholder থাকে। Provisioner-এর তৈরি দ্বিতীয় runtime overlay সেই চারটি URL override করে; মূল PKI file-এ placeholder edit করার প্রয়োজন নেই। Offline issuer-root private key শুধু test trust bundle sign করার fixture; কোনো running service-এর environment-এ সেটি দেওয়া হয় না।

Fixture generator-এর checks চালাতে:

```bash
python3 tools/test_mtls_fixture_generator.py
```

এই fixture-গুলো local acceptance-এর জন্য; production key, CA, trust root বা deployment secret হিসেবে ব্যবহার করা যাবে না। Generated output repository-তে commit করবেন না।

## 4. Environment file

একটি trusted shell environment file তৈরি করুন। এটি shell code হিসেবে `source` করা হবে; অজানা উৎসের file ব্যবহার করবেন না। File permission `0600` বা `0400` রাখুন। Secret value chat, Git বা source file-এ দেবেন না।

কমপক্ষে নিচের variable-গুলো সেট করুন:

```bash
# Four independent PostgreSQL databases; all names end in _test.
KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL='postgres://...@127.0.0.1:5432/keel_ea_test?sslmode=disable'
KEEL_WITNESS_DATABASE_URL='postgres://...@127.0.0.1:5432/keel_witness_test?sslmode=disable'
KEEL_ACCOUNT_ANCHOR_DATABASE_URL='postgres://...@127.0.0.1:5432/keel_account_anchor_test?sslmode=disable'
KEEL_ANCHOR_DATABASE_URL='postgres://...@127.0.0.1:5432/keel_global_anchor_test?sslmode=disable'

# Service identity; issuer IDs must match, as must Witness/Anchor log IDs.
KEEL_ENROLLMENT_AUTHORITY_ISSUER_ID='...'
KEEL_ENROLLMENT_AUTHORITY_ISSUER_KEY_ID='...'
KEEL_ENROLLMENT_AUTHORITY_WITNESS_ID='...'
KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE='/secure-test/ea-signing-key.pem'
KEEL_WITNESS_ISSUER_ID='...'
KEEL_WITNESS_ID='...'
KEEL_WITNESS_LOG_ID='...'
KEEL_WITNESS_ISSUER_TRUST_ROOT_PUBLIC_KEY='...'
KEEL_WITNESS_ISSUER_TRUST_BUNDLE_FILE='/secure-test/issuer-trust-bundle.json'
KEEL_WITNESS_SIGNING_KEY_FILE='/secure-test/witness-signing-key.pem'
KEEL_WITNESS_TREE_ANCHOR_PUBLIC_KEY='...'
KEEL_ANCHOR_LOG_ID='...'
KEEL_ANCHOR_WITNESS_KEY_ID='...'
KEEL_ANCHOR_WITNESS_PUBLIC_KEY='...'
KEEL_ANCHOR_SIGNING_KEY_FILE='/secure-test/global-anchor-signing-key.pem'
KEEL_REGISTRATION_TOKEN='at-least-32-random-test-characters'

# Server-side TLS identities and inbound client trust/fingerprint allowlists.
KEEL_ENROLLMENT_AUTHORITY_TLS_CERT_FILE='/secure-test/ea-server.crt'
KEEL_ENROLLMENT_AUTHORITY_TLS_KEY_FILE='/secure-test/ea-server.key'
KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE='/secure-test/api-client-ca.crt'
KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256='64-hex-api-ea-leaf-fingerprint'
KEEL_WITNESS_TLS_CERT_FILE='/secure-test/witness-server.crt'
KEEL_WITNESS_TLS_KEY_FILE='/secure-test/witness-server.key'
KEEL_WITNESS_CLIENT_CA_FILE='/secure-test/api-client-ca.crt'
KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256='64-hex-api-witness-leaf-fingerprint'
KEEL_ACCOUNT_ANCHOR_TLS_CERT_FILE='/secure-test/account-anchor-server.crt'
KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE='/secure-test/account-anchor-server.key'
KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE='/secure-test/witness-client-ca.crt'
KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256='64-hex-witness-account-leaf-fingerprint'
KEEL_ANCHOR_TLS_CERT_FILE='/secure-test/global-anchor-server.crt'
KEEL_ANCHOR_TLS_KEY_FILE='/secure-test/global-anchor-server.key'
KEEL_ANCHOR_CLIENT_CA_FILE='/secure-test/witness-client-ca.crt'
KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256='64-hex-witness-tree-leaf-fingerprint'

# API outbound clients.
KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE='/secure-test/service-server-ca.crt'
KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE='/secure-test/api-ea-client.crt'
KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE='/secure-test/api-ea-client.key'
KEEL_WITNESS_TLS_CA_FILE='/secure-test/service-server-ca.crt'
KEEL_WITNESS_MTLS_CERT_FILE='/secure-test/api-witness-client.crt'
KEEL_WITNESS_MTLS_KEY_FILE='/secure-test/api-witness-client.key'

# Witness outbound clients to the two Anchors.
KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE='/secure-test/service-server-ca.crt'
KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE='/secure-test/witness-account-client.crt'
KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE='/secure-test/witness-account-client.key'
KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE='/secure-test/service-server-ca.crt'
KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE='/secure-test/witness-tree-client.crt'
KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE='/secure-test/witness-tree-client.key'

# CA-trusted but intentionally unpinned client certificates for negative tests.
KEEL_TEST_UNPINNED_API_CERT_FILE='/secure-test/unpinned-api-client.crt'
KEEL_TEST_UNPINNED_API_KEY_FILE='/secure-test/unpinned-api-client.key'
KEEL_TEST_UNPINNED_WITNESS_CERT_FILE='/secure-test/unpinned-witness-client.crt'
KEEL_TEST_UNPINNED_WITNESS_KEY_FILE='/secure-test/unpinned-witness-client.key'
```

Port default: API `127.0.0.1:18080`, Account Anchor `127.0.0.1:18443`, Global Anchor `127.0.0.1:18444`, Witness `127.0.0.1:18445`, Enrollment Authority `127.0.0.1:18446`। Certificate SAN ও URL host এগুলোর সঙ্গে মিলতে হবে। Port override করতে চাইলে listen address ও সংশ্লিষ্ট URL দুটোই একইভাবে বদলান।

## 5. চালানোর নিয়ম

```bash
chmod 600 /secure-test/keel-mtls-fixtures/keel-mtls-test.env
bash tools/provision-mtls-test-databases.sh \
  'postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable' \
  /secure-test/keel-mtls-runtime-databases.env
bash tools/run-mtls-process-gate.sh \
  /secure-test/keel-mtls-fixtures/keel-mtls-test.env \
  /secure-test/keel-mtls-runtime-databases.env
```

প্রয়োজনীয় tool: Go, curl, OpenSSL, Python 3, Bash, `ps`, `tr`, `tail` ও GNU `stat`। PostgreSQL driver dependency build-এর সময় Go module cache-এ থাকতে হবে অথবা Go proxy/network access থাকতে হবে। Harness ছয়টি client certificate/private-key pair মেলে কি না, চারটি intended client identity সংশ্লিষ্ট allowlist-এ আছে কি না এবং দুটি negative identity কোনো সংশ্লিষ্ট allowlist-এ নেই কি না preflight-এ যাচাই করে। এরপর unpinned negative-test certificate-গুলো চারটি server-side client CA-তে সত্যিই trusted এবং `clientAuth`-valid কি না `openssl verify -purpose sslclient` দিয়ে যাচাই করে। Negative checks-ও failure class নির্দিষ্ট করে: চারটি no-certificate check এবং Enrollment Authority unpinned check-এ TLS handshake ব্যর্থ হয়ে HTTP status `000` হতে হবে; Witness ও দুই Anchor-এর unpinned checks-এ TLS handshake সফল হওয়ার পর fingerprint middleware থেকে HTTP `401` আসতে হবে; TLS 1.2-only check-এও handshake fail ও HTTP `000` আবশ্যক। ফলে ভুল key, wrong route/HTTP 404 বা সাধারণ server error-কে security rejection হিসেবে false-pass করানো যাবে না। Preflight helper-এর unit test `python3 tools/test_mtls_gate_preflight.py` দিয়ে চালানো যায়। Database server-গুলো আগে থেকে চলমান এবং migrated থাকতে হবে।

Harness success হলে শেষে `PASS` দেখাবে এবং সব child process graceful shutdown করবে। কোনো readiness বা negative check ব্যর্থ হলে process log-এর শেষ 80 লাইন দেখিয়ে test non-zero exit করবে। Harness কোনো migration/role cleanup করে না।

## 6. Gate সীমা ও পরবর্তী কাজ

এই harness কেবল readiness-chain transport ও mTLS identity enforcement cover করে। পাঁচ process-এর API-টি ইচ্ছাকৃতভাবে in-memory test store ব্যবহার করে; এটি API PostgreSQL durability প্রমাণ করে না। আলাদা `postgres-integration` CI job-এ চারটি store-এর integration tests চলে। পরবর্তী acceptance-এ যোগ করতে হবে:

- বাস্তব `/v2/accounts/bootstrap` enrollment transaction এবং Witness registration receipt যাচাই;
- Witness থেকে দুই Anchor-এ বাস্তব checkpoint/tree-head append ও receipt verification;
- Anchor/Witness/API restart-এর পর state re-load;
- PostgreSQL service restart, crash recovery ও backup restore drill;
- certificate expiry, hostname mismatch, wrong EKU, CA mismatch এবং rotation/revocation;
- নতুন `five-process-mtls` GitHub Actions job বাস্তবে চালিয়ে runner logs, acceptance result ও machine-readable artifacts audit করা।

পাঁচটি process test পাস করলেও production approval হবে না। বর্তমানে EA, Witness, Account Anchor ও Global Anchor signer/deployment configuration development-only; independent operational controls ও external review এখনো প্রয়োজন।
