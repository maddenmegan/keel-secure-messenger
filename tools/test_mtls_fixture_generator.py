#!/usr/bin/env python3
"""Offline acceptance tests for generate-mtls-test-fixtures.py."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "tools" / "generate-mtls-test-fixtures.py"
PREFLIGHT = ROOT / "tools" / "mtls_gate_preflight.py"


def run(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    completed = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if check and completed.returncode != 0:
        raise AssertionError(
            f"command failed: {args!r}\nstdout={completed.stdout.decode(errors='replace')}\n"
            f"stderr={completed.stderr.decode(errors='replace')}"
        )
    return completed


def decode_b64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def fingerprint(cert: Path) -> str:
    der = run(["openssl", "x509", "-in", str(cert), "-outform", "DER"]).stdout
    return hashlib.sha256(der).hexdigest()


class FixtureGeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Generate one independent fixture set for the whole test class. This
        # keeps the tests fast and avoids repeatedly generating private keys.
        cls.temp = tempfile.TemporaryDirectory(prefix="keel-fixture-test-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.output = cls.root / "fixtures"
        run(["python3", str(GENERATOR), str(cls.output)])
        cls.env_file = cls.output / "keel-mtls-test.env"
        cls.private = cls.output / "private"
        cls.pki = cls.output / "pki"

    def env(self) -> dict[str, str]:
        script = (
            'set -a; source "$1"; set +a; '
            'python3 -c "import json,os; print(json.dumps(dict(os.environ)))"'
        )
        output = run(["bash", "-c", script, "fixture-env", str(self.env_file)]).stdout
        return json.loads(output)

    def test_permissions_and_sensitive_file_layout(self) -> None:
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.private.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.env_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.output / "README.txt").stat().st_mode & 0o777, 0o600)
        private_files = list(self.private.glob("*.key"))
        self.assertGreaterEqual(len(private_files), 15)
        for path in private_files:
            self.assertTrue(path.is_file() and not path.is_symlink(), path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, path)

    def test_all_six_client_pairs_match_and_preflight_pins_only_positive_clients(self) -> None:
        pairs = [
            ("api_ea", "api-client-ca.crt"),
            ("api_witness", "api-client-ca.crt"),
            ("witness_account", "witness-client-ca.crt"),
            ("witness_global", "witness-client-ca.crt"),
            ("unpinned_api", "api-client-ca.crt"),
            ("unpinned_witness", "witness-client-ca.crt"),
        ]
        for name, ca_name in pairs:
            cert = self.pki / f"{name}.crt"
            key = self.private / f"{name}.key"
            run(["python3", str(PREFLIGHT), "verify-keypair", "--cert", str(cert), "--key", str(key), "--label", name])
            run(["openssl", "verify", "-purpose", "sslclient", "-CAfile", str(self.pki / ca_name), str(cert)])

        environment = self.env()
        allowlist_cases = [
            ("api_ea", "KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256", "present"),
            ("api_witness", "KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256", "present"),
            ("witness_account", "KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256", "present"),
            ("witness_global", "KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256", "present"),
            ("unpinned_api", "KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256", "absent"),
            ("unpinned_api", "KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256", "absent"),
            ("unpinned_witness", "KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256", "absent"),
            ("unpinned_witness", "KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256", "absent"),
        ]
        for cert_name, variable, expected in allowlist_cases:
            run([
                "python3", str(PREFLIGHT), "check-allowlist",
                "--cert", str(self.pki / f"{cert_name}.crt"),
                "--raw", environment[variable], "--expect", expected,
                "--label", f"{cert_name}:{variable}",
            ])

    def test_server_certificates_have_loopback_san_server_auth_and_matching_keys(self) -> None:
        for name in ("ea_server", "witness_server", "account_server", "global_server"):
            cert = self.pki / f"{name}.crt"
            key = self.private / f"{name}.key"
            run(["python3", str(PREFLIGHT), "verify-keypair", "--cert", str(cert), "--key", str(key), "--label", name])
            run([
                "openssl", "verify", "-purpose", "sslserver", "-verify_ip", "127.0.0.1",
                "-CAfile", str(self.pki / "server-ca.crt"), str(cert),
            ])

    def test_generated_runbook_uses_password_free_admin_uri(self) -> None:
        readme = (self.output / "README.txt").read_text(encoding="utf-8")
        self.assertIn("securely prompts for the admin password without echo", readme)
        self.assertIn("non-interactive CI only", readme)
        self.assertIn("mode-0600", readme)
        self.assertIn("PGPASSFILE", readme)
        self.assertIn("postgres://ADMIN@127.0.0.1:5432/postgres", readme)
        self.assertNotIn("ADMIN:PASS@", readme)
        self.assertIn("PostgreSQL superuser", readme)

    def test_env_has_distinct_disposable_database_targets_and_required_paths(self) -> None:
        environment = self.env()
        db_vars = (
            "KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL", "KEEL_WITNESS_DATABASE_URL",
            "KEEL_ACCOUNT_ANCHOR_DATABASE_URL", "KEEL_ANCHOR_DATABASE_URL",
        )
        db_urls = [environment[name] for name in db_vars]
        self.assertEqual(len(set(db_urls)), 4)
        self.assertTrue(all(url.startswith("postgres://") and url.endswith("?sslmode=disable") for url in db_urls))
        self.assertTrue(all(re.search(r"/[^/?]+_test\?", url) for url in db_urls))

        required_file_vars = [
            "KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE", "KEEL_WITNESS_SIGNING_KEY_FILE",
            "KEEL_WITNESS_ISSUER_TRUST_BUNDLE_FILE", "KEEL_ANCHOR_SIGNING_KEY_FILE",
            "KEEL_ENROLLMENT_AUTHORITY_TLS_CERT_FILE", "KEEL_ENROLLMENT_AUTHORITY_TLS_KEY_FILE",
            "KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE", "KEEL_WITNESS_TLS_CERT_FILE",
            "KEEL_WITNESS_TLS_KEY_FILE", "KEEL_WITNESS_CLIENT_CA_FILE",
            "KEEL_ACCOUNT_ANCHOR_TLS_CERT_FILE", "KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE",
            "KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE", "KEEL_ANCHOR_TLS_CERT_FILE",
            "KEEL_ANCHOR_TLS_KEY_FILE", "KEEL_ANCHOR_CLIENT_CA_FILE",
            "KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE", "KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE",
            "KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE", "KEEL_WITNESS_TLS_CA_FILE",
            "KEEL_WITNESS_MTLS_CERT_FILE", "KEEL_WITNESS_MTLS_KEY_FILE",
            "KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE", "KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE",
            "KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE", "KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE",
            "KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE", "KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE",
            "KEEL_TEST_UNPINNED_API_CERT_FILE", "KEEL_TEST_UNPINNED_API_KEY_FILE",
            "KEEL_TEST_UNPINNED_WITNESS_CERT_FILE", "KEEL_TEST_UNPINNED_WITNESS_KEY_FILE",
        ]
        for name in required_file_vars:
            path = Path(environment[name])
            self.assertTrue(path.is_file() and not path.is_symlink(), f"{name} -> {path}")
        self.assertEqual(len(environment["KEEL_REGISTRATION_TOKEN"]), 64)

    def test_service_signers_are_ed25519_pkcs8_and_offline_root_private_key_is_not_exported(self) -> None:
        environment = self.env()
        key_names = (
            "KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE",
            "KEEL_WITNESS_SIGNING_KEY_FILE",
            "KEEL_ANCHOR_SIGNING_KEY_FILE",
        )
        for name in key_names:
            key_path = Path(environment[name])
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
            output = run(["openssl", "pkey", "-in", str(key_path), "-text", "-noout"]).stdout
            self.assertIn(b"ED25519", output.upper())
        offline_root = str(self.private / "offline-issuer-root.key")
        self.assertNotIn(offline_root, "\n".join(self.env_file.read_text(encoding="utf-8").splitlines()))

    def test_trust_bundle_has_derived_key_id_and_valid_offline_root_signature(self) -> None:
        bundle_path = self.pki / "issuer-trust-bundle.json"
        bundle = json.loads(bundle_path.read_text(encoding="ascii"))
        self.assertEqual(bundle["protocol_version"], 1)
        self.assertEqual(bundle["bundle_version"], 1)
        self.assertEqual(bundle["issuer_id"], "keel_test_issuer_01")
        self.assertEqual(bundle["witness_id"], "keel_test_witness_01")
        self.assertEqual(len(bundle["keys"]), 1)
        key = bundle["keys"][0]
        public_key = decode_b64url(key["public_key"])
        derived_id = "ik_" + base64.urlsafe_b64encode(hashlib.sha256(public_key).digest()[:16]).decode().rstrip("=")
        self.assertEqual(key["key_id"], derived_id)

        previous = bundle["previous_bundle_sha256"]
        payload = "\n".join([
            "KEEL-ENROLLMENT-ISSUER-TRUST-BUNDLE-V1",
            str(bundle["protocol_version"]), bundle["issuer_id"], bundle["witness_id"],
            str(bundle["bundle_version"]), previous, str(bundle["issued_at_unix"]),
            str(bundle["expires_at_unix"]),
            "\n".join([
                key["key_id"], key["public_key"], str(key["not_before_unix"]),
                str(key["not_after_unix"]), "0",
            ]),
        ]).encode("utf-8")
        root_key = self.private / "offline-issuer-root.key"
        root_public_pem = self.root / "offline-root-public.pem"
        payload_file = self.root / "payload.bin"
        signature_file = self.root / "signature.bin"
        root_public_pem.write_bytes(run([
            "openssl", "pkey", "-in", str(root_key), "-pubout",
        ]).stdout)
        payload_file.write_bytes(payload)
        signature_file.write_bytes(decode_b64url(bundle["root_signature"]))
        run([
            "openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey",
            str(root_public_pem), "-in", str(payload_file), "-sigfile", str(signature_file),
        ])

        environment = self.env()
        root_raw = decode_b64url(environment["KEEL_WITNESS_ISSUER_TRUST_ROOT_PUBLIC_KEY"])
        self.assertEqual(root_raw, run([
            "openssl", "pkey", "-in", str(root_key), "-pubout", "-outform", "DER",
        ]).stdout[-32:])

    def test_refuses_to_overwrite_existing_output(self) -> None:
        env_before = self.env_file.read_bytes()
        result = run(["python3", str(GENERATOR), str(self.output)], check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"refusing to overwrite", result.stderr)
        self.assertEqual(self.env_file.read_bytes(), env_before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
