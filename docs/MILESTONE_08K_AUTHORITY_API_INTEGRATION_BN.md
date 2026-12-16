# KEEL 08K — Enrollment Authority থেকে API bootstrap integration

**তারিখ:** ১১ ডিসেম্বর ২০২৬  
**অবস্থা:** source-level orchestration ও in-memory HTTPS integration tests আছে; production deployment নয়।

## ১. উদ্দেশ্য

আগের source baseline-এ Enrollment Authority signed bootstrap attestation তৈরি করতে পারত এবং Witness attestation যাচাই করে account-root registration anchor করতে পারত। কিন্তু API-র account creation path পুরোনো operator registration token-এর ওপর নির্ভরশীল ছিল। এই update-এ API-তে `/v2/accounts/bootstrap` orchestration যুক্ত হয়েছে, যাতে identity authority হিসেবে Enrollment Authority এবং cryptographic registration gate হিসেবে Witness একই flow-তে অংশ নেয়।

## ২. Request contract

`POST /v2/accounts/bootstrap`

প্রয়োজনীয় JSON fields:

| Field | অর্থ | Validation |
|---|---|---|
| `idempotency_key` | একই enrollment retry শনাক্ত করে | canonical unpadded base64url; কমপক্ষে 16 random bytes entropy, সর্বোচ্চ 64 bytes |
| `username` | প্রস্তাবিত account username | trimmed lowercase canonical form ও username pattern |
| `device_id` | প্রথম device-এর opaque ID | সীমাবদ্ধ opaque ID pattern |
| `identity_public_key` | device identity key | base64url DER-encoded supported P-256 public key |
| `signing_public_key` | device signing key | base64url DER-encoded supported P-256 public key |
| `account_root_signing_public_key` | account root public key | canonical base64url 32-byte Ed25519 public key |
| `device_binding_signature` | প্রথম device possession/binding proof | identity private key দিয়ে transcript-এ ECDSA signature; DER format/size checked |

Transcript hash-এ canonical username, device ID, signing key এবং root public key bind করা হয়। API enrollment authority-কে অনুরোধ পাঠানোর আগেই device proof যাচাই করে। Request body সর্বোচ্চ 12 KiB; unknown/duplicate JSON key, invalid UTF-8, extra JSON value, query string, compressed content এবং ভুল content type reject হয়।

## ৩. Registration order

1. **API local validation:** username/device ID, canonical base64url, key encoding ও P-256 proof-of-possession যাচাই।
2. **Enrollment Authority:** একই `idempotency_key` ও request fingerprint দিয়ে bootstrap identity তৈরি করে signed attestation দেয়। Authority exact same retry-তে আগের attestation ফেরায়; key-টির সঙ্গে ভিন্ন request হলে conflict হয়।
3. **API binding check:** Authority response-এ username, device ID, device identity key, signing key, account root key, device signature এবং transcript hash submitted request-এর সঙ্গে byte-for-byte মেলে কি না যাচাই করে। Attestation-এর canonical payload/digest structure যাচাই হয়।
4. **Witness:** API attestation Witness HTTPS client-এ পাঠায়। Witness-এর rotating issuer trust verifier-কে issuer bundle signature, issuer key lifecycle/revocation, attestation signature, expiry ও device PoP যাচাই করতে হবে। Witness সফলভাবে account root নিবন্ধন ও external anti-rollback anchors-এ reconcile করার পরেই `201 registered` দেয়।
5. **API storage:** Witness success-এর পর API account এবং first-device row তৈরি করে।

অর্থাৎ **Authority → Witness → API database**। API শুধু attestation parse/digest দেখে সেটিকে trusted ঘোষণা করে না; Witness-এর verified registration response হলো API account write-এর আগের cryptographic gate।

## ৪. Retry ও distributed failure semantics

Enrollment Authority-এর idempotency record, Witness-এর root registration এবং API database তিনটি পৃথক durable store/transaction domain। এদের মধ্যে distributed atomic transaction নেই। তাই এটি recoverable workflow/saga, একক ACID transaction নয়।

- একই request/idempotency key retry করলে Authority একই attestation ফেরায় এবং Witness exact root/event/digest registration-এ idempotent success দেয়।
- API-র account insert-এ error বা connection-loss হলে API exact existing account row, username mapping, identity key, root key, device/account mapping ও signing key মিলিয়ে দেখে। সব binding মিলে গেলেই `200 already_created`; mismatch হলে success নয়।
- Witness commit হয়ে API database write স্থায়ীভাবে ব্যর্থ হলে Witness-এ root registration থেকে যেতে পারে, অথচ API account row না-ও থাকতে পারে। Retry-তে একই idempotency request দিয়ে API write পুনরায় চেষ্টা করা যাবে। Identity বদলে নতুন registration করা যাবে না; অসামঞ্জস্য থাকলে operator investigation প্রয়োজন।
- এই distributed workflow-এ auto-compensating delete করা হয় না; Witness-এ anchored root registration মুছে ফেলা anti-rollback/audit history ভাঙতে পারে।

Response:

| HTTP | `status`/error | অর্থ |
|---|---|---|
| `201` | `created` | নতুন API account ও first-device row তৈরি |
| `200` | `already_created` | একই identity/device binding আগে থেকেই সম্পূর্ণভাবে আছে |
| `400` | `invalid_bootstrap_request` | request syntax, key/proof বা identifier validation ব্যর্থ |
| `409` | enrollment / Witness / API conflict | idempotency, username, root registration বা account state conflict |
| `410` | `legacy_bootstrap_disabled` | external authority mode চালু; legacy token route বন্ধ |
| `502` | invalid/rejected authority or Witness attestation | upstream cryptographic binding/rejection issue |
| `503` | dependency / store unavailable | upstream বা API storage সাময়িকভাবে unavailable |

## ৫. Legacy route fencing

যখন Enrollment Authority বা Witness-এর কোনো একটি dependency configured হয়, configuration validation-এ উভয়টি বাধ্যতামূলক। External mode-এ `/v1/accounts/bootstrap` operator-token route `410 legacy_bootstrap_disabled` ফেরায়। এতে একই deployment-এ দুইটি আলাদা identity issuer parallelভাবে খোলা থাকে না। দুই dependency-ই অনুপস্থিত থাকলে পুরোনো route কেবল development/backward-compatibility mode-এ থাকে।

## ৬. Readiness

`GET /readyz` external mode-এ Authority ও Witness—দুইটির `GET /readyz` যাচাই করে। কোনো একটি dependency configured না থাকলে, `Ready(context.Context)` contract অনুপস্থিত থাকলে, TLS/readiness request ব্যর্থ হলে বা remote status `ready` না হলে API `503 not-ready` ফেরায়। এরপর API store-এর PostgreSQL Ping-ও যাচাই হয়, যদি SQL store চালু থাকে। Readiness response production-security certification নয়।

## ৭. API outbound mTLS configuration

`cmd/api`-তে দুই service-এর CA bundle এবং client certificate আলাদা:

| Prefix | Required variables |
|---|---|
| Enrollment Authority | `KEEL_ENROLLMENT_AUTHORITY_URL`, `KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE`, `KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE`, `KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE` |
| Witness registration | `KEEL_WITNESS_URL`, `KEEL_WITNESS_TLS_CA_FILE`, `KEEL_WITNESS_MTLS_CERT_FILE`, `KEEL_WITNESS_MTLS_KEY_FILE` |

উভয় URL-ই HTTPS origin হতে হবে। API client normal server certificate/hostname verification করে, TLS 1.3 বাধ্য করে, proxy ব্যবহার করে না, redirect follow করে না এবং আট সেকেন্ডের bounded HTTP client timeout ব্যবহার করে। Private key file regular non-symlink এবং group/other permissions-বিহীন হতে হয়।

**গুরুত্বপূর্ণ:** API-side Witness mTLS client certificate load/send করে, কিন্তু বর্তমান `witnesshttp.NewHandler` নিজে peer certificate fingerprint enforce করে না এবং runnable `cmd/witness` private mTLS listener এখনও নেই। তাই এই source integration-কে deploy করা নিরাপদ নয়; Witness registration endpoint expose করার আগে server-side `RequireAndVerifyClientCert` + exact certificate fingerprint allowlist private listener-এ enforce করতে হবে। Network-level private isolation alone production authentication-এর বিকল্প নয়।

## ৮. এখনো অসম্পূর্ণ

- Runnable `cmd/witness`, private registration listener-এর server-side mTLS/fingerprint check এবং separate public proof/read listener।
- `SQLWitness` startup wiring: dedicated Witness PostgreSQL, rotating issuer verifier, 08K per-account Anchor HTTP client এবং 08L Global Anchor HTTP client।
- Live PostgreSQL migrations/role/locks/CAS/restart/concurrency acceptance এবং independent process E2E tests।
- API-এর account DB এবং Authority/Witness DB পৃথক trust/backup/failure domain হিসেবে বাস্তবে deploy করা।
- Android first-device enrollment ও attestation signature/key ID/issuer/Witness scope/expiry verification।
- KMS/HSM signer, offline-root signing ceremony, backup rollback anchor, distributed abuse controls এবং independent security review।

এই ধাপ `/v2/accounts/bootstrap`-এর source orchestration যোগ করেছে; এটি সম্পূর্ণ Witness deployment, full E2E production chain বা production-ready identity platform নয়।
