#!/usr/bin/env python3
"""Generate disposable, local-only PKI and signing fixtures for the KEEL mTLS gate.

This utility is for development/acceptance tests only. It creates a new output
folder and refuses to overwrite existing paths. It does not create databases,
roles, migrations, or production credentials.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Sequence


class FixtureError(Exception):
    """A controlled fixture-generation error."""


def run(command: Sequence[str], *, input_bytes: bytes | None = None) -> bytes:
    try:
        completed = subprocess.run(
            list(command),
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except FileNotFoundError as exc:
        raise FixtureError(f"required executable is unavailable: {command[0]}") from exc
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise FixtureError(f"command failed ({Path(command[0]).name}): {detail[-1200:]}")
    return completed.stdout


def write_private(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink(missing_ok=True)
        finally:
            raise
    os.chmod(path, 0o600)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def generate_ed25519_key(path: Path) -> bytes:
    run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(path)])
    os.chmod(path, 0o600)
    der = run(["openssl", "pkey", "-in", str(path), "-pubout", "-outform", "DER"])
    # RFC 8410 SubjectPublicKeyInfo prefix for Ed25519, followed by 32 raw bytes.
    prefix = bytes.fromhex("302a300506032b6570032100")
    if len(der) != len(prefix) + 32 or not der.startswith(prefix):
        raise FixtureError(f"OpenSSL returned an unexpected Ed25519 public-key encoding: {path.name}")
    return der[-32:]


def make_ca(name: str, private_dir: Path, pki_dir: Path) -> tuple[Path, Path]:
    key_path = private_dir / f"{name}.key"
    cert_path = pki_dir / f"{name}.crt"
    run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key_path)])
    os.chmod(key_path, 0o600)
    run([
        "openssl", "req", "-new", "-x509", "-key", str(key_path),
        "-out", str(cert_path), "-days", "3650",
        "-subj", f"/CN=KEEL TEST {name}",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
    ])
    os.chmod(cert_path, 0o644)
    return key_path, cert_path


def make_leaf(
    name: str,
    common_name: str,
    purpose: str,
    ca_key: Path,
    ca_cert: Path,
    private_dir: Path,
    pki_dir: Path,
    *,
    server_san: bool = False,
) -> tuple[Path, Path]:
    key_path = private_dir / f"{name}.key"
    csr_path = pki_dir / f"{name}.csr"
    cert_path = pki_dir / f"{name}.crt"
    ext_path = pki_dir / f"{name}.ext"

    run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key_path)])
    os.chmod(key_path, 0o600)
    run(["openssl", "req", "-new", "-key", str(key_path), "-out", str(csr_path), "-subj", f"/CN={common_name}"])

    extensions = [
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical,digitalSignature",
        f"extendedKeyUsage={purpose}",
        "subjectKeyIdentifier=hash",
        "authorityKeyIdentifier=keyid,issuer",
    ]
    if server_san:
        extensions.append("subjectAltName=IP:127.0.0.1,DNS:localhost")
    ext_path.write_text("\n".join(extensions) + "\n", encoding="ascii")
    serial = "0x" + secrets.token_hex(16)
    run([
        "openssl", "x509", "-req", "-in", str(csr_path),
        "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-set_serial", serial, "-out", str(cert_path), "-days", "30",
        "-extfile", str(ext_path),
    ])
    os.chmod(cert_path, 0o644)
    csr_path.unlink(missing_ok=True)
    ext_path.unlink(missing_ok=True)
    return key_path, cert_path


def certificate_fingerprint(cert_path: Path) -> str:
    der = run(["openssl", "x509", "-in", str(cert_path), "-outform", "DER"])
    return hashlib.sha256(der).hexdigest()


def derive_issuer_key_id(public_key: bytes) -> str:
    return "ik_" + b64url(hashlib.sha256(public_key).digest()[:16])


def derive_witness_key_id(public_key: bytes) -> str:
    return b64url(hashlib.sha256(public_key).digest()[:16])


def make_trust_bundle(
    *,
    private_dir: Path,
    pki_dir: Path,
    issuer_public_key: bytes,
    issuer_id: str,
    witness_id: str,
    now: int,
) -> tuple[Path, bytes]:
    root_key = private_dir / "offline-issuer-root.key"
    root_public = generate_ed25519_key(root_key)
    bundle_path = pki_dir / "issuer-trust-bundle.json"
    root_public_path = pki_dir / "offline-issuer-root.pub.b64url"
    root_public_path.write_text(b64url(root_public) + "\n", encoding="ascii")
    os.chmod(root_public_path, 0o644)

    issuer_key_id = derive_issuer_key_id(issuer_public_key)
    expires = now + 7 * 24 * 60 * 60
    key_not_before = now - 60
    key_not_after = expires
    previous_digest = b64url(bytes(32))
    payload_parts = [
        "KEEL-ENROLLMENT-ISSUER-TRUST-BUNDLE-V1",
        "1",
        issuer_id,
        witness_id,
        "1",
        previous_digest,
        str(now),
        str(expires),
        "\n".join([
            issuer_key_id,
            b64url(issuer_public_key),
            str(key_not_before),
            str(key_not_after),
            "0",
        ]),
    ]
    payload = "\n".join(payload_parts).encode("utf-8")
    payload_path = pki_dir / ".issuer-trust-payload.tmp"
    payload_path.write_bytes(payload)
    signature = run([
        "openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(root_key),
        "-in", str(payload_path),
    ])
    if len(signature) != 64:
        raise FixtureError("OpenSSL returned an invalid Ed25519 trust-bundle signature")
    bundle = {
        "protocol_version": 1,
        "issuer_id": issuer_id,
        "witness_id": witness_id,
        "bundle_version": 1,
        "previous_bundle_sha256": previous_digest,
        "issued_at_unix": now,
        "expires_at_unix": expires,
        "keys": [{
            "key_id": issuer_key_id,
            "public_key": b64url(issuer_public_key),
            "not_before_unix": key_not_before,
            "not_after_unix": key_not_after,
        }],
        "root_signature": b64url(signature),
    }
    bundle_path.write_text(json.dumps(bundle, separators=(",", ":"), sort_keys=True) + "\n", encoding="ascii")
    os.chmod(bundle_path, 0o644)
    payload_path.unlink(missing_ok=True)

    # Verify the signature immediately with the generated public root.
    verify_payload = pki_dir / ".issuer-trust-verify-payload.tmp"
    verify_sig = pki_dir / ".issuer-trust-verify-signature.tmp"
    verify_payload.write_bytes(payload)
    verify_sig.write_bytes(signature)
    # Use a PEM public-key representation for OpenSSL's verifier.
    root_pub_pem = pki_dir / ".offline-root.pub.pem"
    run(["openssl", "pkey", "-in", str(root_key), "-pubout", "-out", str(root_pub_pem)])
    run([
        "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
        "-inkey", str(root_pub_pem), "-in", str(verify_payload), "-sigfile", str(verify_sig),
    ])
    for temporary in (verify_payload, verify_sig, root_pub_pem):
        temporary.unlink(missing_ok=True)
    return bundle_path, root_public


def shell_env_line(name: str, value: str) -> str:
    return f"export {name}={shlex.quote(value)}"


def create_environment_file(
    out_dir: Path,
    files: dict[str, Path],
    fingerprints: dict[str, str],
    issuer_key_id: str,
    issuer_public_key: bytes,
    witness_public_key: bytes,
    anchor_public_key: bytes,
    root_public_key: bytes,
) -> Path:
    issuer_id = "keel_test_issuer_01"
    witness_id = "keel_test_witness_01"
    log_id = "keel_test_log_01"
    values = {
        "KEEL_REGISTRATION_TOKEN": secrets.token_urlsafe(48),
        "KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL": "postgres://keel_ea_test:CHANGE_ME@127.0.0.1:5432/keel_ea_test?sslmode=disable",
        "KEEL_WITNESS_DATABASE_URL": "postgres://keel_witness_test:CHANGE_ME@127.0.0.1:5432/keel_witness_test?sslmode=disable",
        "KEEL_ACCOUNT_ANCHOR_DATABASE_URL": "postgres://keel_account_anchor_test:CHANGE_ME@127.0.0.1:5432/keel_account_anchor_test?sslmode=disable",
        "KEEL_ANCHOR_DATABASE_URL": "postgres://keel_global_anchor_test:CHANGE_ME@127.0.0.1:5432/keel_global_anchor_test?sslmode=disable",
        "KEEL_ENROLLMENT_AUTHORITY_ISSUER_ID": issuer_id,
        "KEEL_ENROLLMENT_AUTHORITY_ISSUER_KEY_ID": issuer_key_id,
        "KEEL_ENROLLMENT_AUTHORITY_WITNESS_ID": witness_id,
        "KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE": str(files["issuer_key"]),
        "KEEL_WITNESS_ISSUER_ID": issuer_id,
        "KEEL_WITNESS_ID": witness_id,
        "KEEL_WITNESS_LOG_ID": log_id,
        "KEEL_WITNESS_ISSUER_TRUST_ROOT_PUBLIC_KEY": b64url(root_public_key),
        "KEEL_WITNESS_ISSUER_TRUST_BUNDLE_FILE": str(files["trust_bundle"]),
        "KEEL_WITNESS_SIGNING_KEY_FILE": str(files["witness_key"]),
        "KEEL_WITNESS_TREE_ANCHOR_PUBLIC_KEY": b64url(anchor_public_key),
        "KEEL_ANCHOR_LOG_ID": log_id,
        "KEEL_ANCHOR_WITNESS_KEY_ID": derive_witness_key_id(witness_public_key),
        "KEEL_ANCHOR_WITNESS_PUBLIC_KEY": b64url(witness_public_key),
        "KEEL_ANCHOR_SIGNING_KEY_FILE": str(files["anchor_key"]),
        "KEEL_ENROLLMENT_AUTHORITY_TLS_CERT_FILE": str(files["ea_server_cert"]),
        "KEEL_ENROLLMENT_AUTHORITY_TLS_KEY_FILE": str(files["ea_server_key"]),
        "KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE": str(files["api_client_ca"]),
        "KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256": fingerprints["api_ea"],
        "KEEL_WITNESS_TLS_CERT_FILE": str(files["witness_server_cert"]),
        "KEEL_WITNESS_TLS_KEY_FILE": str(files["witness_server_key"]),
        "KEEL_WITNESS_CLIENT_CA_FILE": str(files["api_client_ca"]),
        "KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256": fingerprints["api_witness"],
        "KEEL_ACCOUNT_ANCHOR_TLS_CERT_FILE": str(files["account_server_cert"]),
        "KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE": str(files["account_server_key"]),
        "KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE": str(files["witness_client_ca"]),
        "KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256": fingerprints["witness_account"],
        "KEEL_ANCHOR_TLS_CERT_FILE": str(files["global_server_cert"]),
        "KEEL_ANCHOR_TLS_KEY_FILE": str(files["global_server_key"]),
        "KEEL_ANCHOR_CLIENT_CA_FILE": str(files["witness_client_ca"]),
        "KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256": fingerprints["witness_global"],
        "KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE": str(files["server_ca"]),
        "KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE": str(files["api_ea_cert"]),
        "KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE": str(files["api_ea_key"]),
        "KEEL_WITNESS_TLS_CA_FILE": str(files["server_ca"]),
        "KEEL_WITNESS_MTLS_CERT_FILE": str(files["api_witness_cert"]),
        "KEEL_WITNESS_MTLS_KEY_FILE": str(files["api_witness_key"]),
        "KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE": str(files["server_ca"]),
        "KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE": str(files["witness_account_cert"]),
        "KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE": str(files["witness_account_key"]),
        "KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE": str(files["server_ca"]),
        "KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE": str(files["witness_global_cert"]),
        "KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE": str(files["witness_global_key"]),
        "KEEL_TEST_UNPINNED_API_CERT_FILE": str(files["unpinned_api_cert"]),
        "KEEL_TEST_UNPINNED_API_KEY_FILE": str(files["unpinned_api_key"]),
        "KEEL_TEST_UNPINNED_WITNESS_CERT_FILE": str(files["unpinned_witness_cert"]),
        "KEEL_TEST_UNPINNED_WITNESS_KEY_FILE": str(files["unpinned_witness_key"]),
    }
    env_path = out_dir / "keel-mtls-test.env"
    body = [
        "# LOCAL TEST ONLY. Trusted shell syntax: this file is sourced by the gate.",
        "# Replace CHANGE_ME DB passwords, create four isolated *_test databases/roles,",
        "# apply migrations as schema owner, then run the gate. Never commit this file.",
    ]
    body.extend(shell_env_line(name, value) for name, value in values.items())
    write_private(env_path, ("\n".join(body) + "\n").encode("utf-8"))
    return env_path


def generate(output_dir: Path) -> Path:
    output_dir = output_dir.expanduser().absolute()
    if output_dir.exists() or output_dir.is_symlink():
        raise FixtureError(f"output path already exists; refusing to overwrite: {output_dir}")
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(mode=0o700)
    os.chmod(output_dir, 0o700)
    private_dir = output_dir / "private"
    pki_dir = output_dir / "pki"
    private_dir.mkdir(mode=0o700)
    pki_dir.mkdir(mode=0o755)

    # Certificate authorities: all service servers share one CA; the two
    # caller trust domains remain separate and match the receiving listeners.
    server_ca_key, server_ca = make_ca("server-ca", private_dir, pki_dir)
    api_ca_key, api_ca = make_ca("api-client-ca", private_dir, pki_dir)
    witness_ca_key, witness_ca = make_ca("witness-client-ca", private_dir, pki_dir)

    files: dict[str, Path] = {
        "server_ca": server_ca,
        "api_client_ca": api_ca,
        "witness_client_ca": witness_ca,
    }
    for short, common_name in (
        ("ea_server", "keel-ea-server"),
        ("witness_server", "keel-witness-server"),
        ("account_server", "keel-account-anchor-server"),
        ("global_server", "keel-global-anchor-server"),
    ):
        key, cert = make_leaf(
            f"{short}", common_name, "serverAuth", server_ca_key, server_ca,
            private_dir, pki_dir, server_san=True,
        )
        files[f"{short}_key"] = key
        files[f"{short}_cert"] = cert

    for short, common_name, ca_key, ca_cert in (
        ("api_ea", "keel-api-to-ea-client", api_ca_key, api_ca),
        ("api_witness", "keel-api-to-witness-client", api_ca_key, api_ca),
        ("unpinned_api", "keel-test-unpinned-api-client", api_ca_key, api_ca),
        ("witness_account", "keel-witness-to-account-anchor-client", witness_ca_key, witness_ca),
        ("witness_global", "keel-witness-to-global-anchor-client", witness_ca_key, witness_ca),
        ("unpinned_witness", "keel-test-unpinned-witness-client", witness_ca_key, witness_ca),
    ):
        key, cert = make_leaf(
            short, common_name, "clientAuth", ca_key, ca_cert, private_dir, pki_dir,
        )
        files[f"{short}_key"] = key
        files[f"{short}_cert"] = cert

    # Offline-root-signed Enrollment Authority trust bundle plus independent
    # Ed25519 service keys. The offline root private key is never referenced by
    # the generated service environment.
    issuer_id = "keel_test_issuer_01"
    witness_id = "keel_test_witness_01"
    issuer_key = private_dir / "enrollment-authority-signing.key"
    issuer_public = generate_ed25519_key(issuer_key)
    witness_key = private_dir / "witness-signing.key"
    witness_public = generate_ed25519_key(witness_key)
    anchor_key = private_dir / "global-anchor-signing.key"
    anchor_public = generate_ed25519_key(anchor_key)
    trust_bundle, root_public = make_trust_bundle(
        private_dir=private_dir,
        pki_dir=pki_dir,
        issuer_public_key=issuer_public,
        issuer_id=issuer_id,
        witness_id=witness_id,
        now=int(time.time()),
    )
    files["issuer_key"] = issuer_key
    files["witness_key"] = witness_key
    files["anchor_key"] = anchor_key
    files["trust_bundle"] = trust_bundle

    fingerprints = {
        name: certificate_fingerprint(files[f"{name}_cert"])
        for name in ("api_ea", "api_witness", "witness_account", "witness_global")
    }
    env_path = create_environment_file(
        output_dir, files, fingerprints,
        derive_issuer_key_id(issuer_public), issuer_public, witness_public,
        anchor_public, root_public,
    )

    # A short local runbook is intentionally non-secret; private material stays
    # under the mode-0700 private/ directory.
    readme = output_dir / "README.txt"
    readme.write_text(
        "KEEL disposable mTLS test fixtures\n"
        "===================================\n\n"
        "This folder is generated for local acceptance testing only. Do not use\n"
        "these keys/certificates in production and do not commit this folder.\n\n"
        "1. Start a disposable loopback PostgreSQL instance. The admin role must\n"
        "   be a PostgreSQL superuser (the provisioner checks rolsuper).\n"
        "2. From the KEEL repository root, provision four separate databases,\n"
        "   migrate them, and create least-privilege runtime roles:\n"
        "   The provisioner securely prompts for the admin password without echo.\n"
        f"   bash tools/provision-mtls-test-databases.sh 'postgres://ADMIN@127.0.0.1:5432/postgres?sslmode=disable' {shlex.quote(str(output_dir / 'keel-mtls-runtime-databases.env'))}\n"
        "   For non-interactive CI only, provide PGPASSWORD as a runner secret;\n"
        "   the script unsets it before child processes and uses a mode-0600\n"
        "   PGPASSFILE for PostgreSQL connections.\n"
        "3. Run the five-process gate with both private environment files:\n"
        f"   bash tools/run-mtls-process-gate.sh {shlex.quote(str(env_path))} {shlex.quote(str(output_dir / 'keel-mtls-runtime-databases.env'))}\n\n"
        "4. Keep both environment files mode 0600 and do not commit this folder.\n\n"
        "The offline-issuer-root.key under private/ is a test-only root signing key.\n"
        "It is not placed in the service environment; Witness receives only its\n"
        "public key. The five-process mTLS harness still uses the API's in-memory\n"
        "test store and does not prove API PostgreSQL persistence.\n",
        encoding="utf-8",
    )
    os.chmod(readme, 0o600)
    return env_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="new output directory (must not already exist)")
    args = parser.parse_args()
    previous_umask = os.umask(0o077)
    try:
        env_path = generate(args.output_dir)
    except (FixtureError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        os.umask(previous_umask)
    print("Created disposable KEEL test fixtures.")
    print(f"Environment file: {env_path}")
    print(f"Private material: {env_path.parent / 'private'} (directory mode 0700; files mode 0600)")
    print("Next: replace CHANGE_ME DB passwords and provision/migrate four isolated *_test databases.")
    print("WARNING: test-only keys; never use in production or commit this folder.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
