#!/usr/bin/env python3
"""Unit tests for KEEL mTLS certificate preflight false-positive guards."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from mtls_gate_preflight import (
    PreflightError,
    certificate_fingerprint,
    check_allowlist,
    parse_allowlist,
    verify_key_pair,
)


class MTLSGatePreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory(prefix="keel-mtls-preflight-")
        cls.root = Path(cls.temp.name)
        cls.cert = cls.root / "client.crt"
        cls.key = cls.root / "client.key"
        cls.other_key = cls.root / "other.key"
        for key_path, common_name in ((cls.key, "keel-test-client"), (cls.other_key, "wrong-key")):
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key_path), "-out", str(cls.cert if key_path == cls.key else cls.root / "other.crt"),
                    "-subj", f"/CN={common_name}", "-days", "1",
                ], check=True, capture_output=True,
            )
        cls.other_cert = cls.root / "other.crt"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def test_matching_certificate_private_key_is_accepted(self) -> None:
        verify_key_pair(self.cert, self.key)

    def test_mismatched_certificate_private_key_is_rejected(self) -> None:
        with self.assertRaisesRegex(PreflightError, "do not form a matching pair"):
            verify_key_pair(self.cert, self.other_key)

    def test_expected_certificate_fingerprint_must_be_allowlisted(self) -> None:
        fingerprint = certificate_fingerprint(self.cert)
        check_allowlist(self.cert, fingerprint.upper(), "present")

    def test_unpinned_certificate_must_not_be_allowlisted(self) -> None:
        allowlist = certificate_fingerprint(self.other_cert)
        check_allowlist(self.cert, allowlist, "absent")

    def test_unpinned_certificate_in_allowlist_is_rejected(self) -> None:
        fingerprint = certificate_fingerprint(self.cert)
        with self.assertRaisesRegex(PreflightError, "present in the configured allowlist"):
            check_allowlist(self.cert, fingerprint, "absent")

    def test_malformed_fingerprint_is_rejected(self) -> None:
        with self.assertRaisesRegex(PreflightError, "64-character SHA-256"):
            parse_allowlist("not-a-fingerprint")

    def test_duplicate_fingerprints_are_rejected(self) -> None:
        fingerprint = certificate_fingerprint(self.cert)
        with self.assertRaisesRegex(PreflightError, "duplicate"):
            parse_allowlist(f"{fingerprint},{fingerprint}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
