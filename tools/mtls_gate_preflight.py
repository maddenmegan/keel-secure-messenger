#!/usr/bin/env python3
"""Fail-closed certificate/key and fingerprint preflight for the KEEL mTLS gate."""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class PreflightError(Exception):
    pass


def _run_openssl(args: list[str], *, input_bytes: bytes | None = None) -> bytes:
    try:
        completed = subprocess.run(
            ["openssl", *args], input=input_bytes, capture_output=True, check=False
        )
    except FileNotFoundError as exc:
        raise PreflightError("OpenSSL executable is unavailable") from exc
    if completed.returncode != 0:
        raise PreflightError("OpenSSL could not inspect the supplied certificate/key")
    return completed.stdout


def certificate_fingerprint(cert_path: Path) -> str:
    output = _run_openssl(
        ["x509", "-in", str(cert_path), "-noout", "-fingerprint", "-sha256"]
    ).decode("ascii", errors="strict").strip()
    if "=" not in output:
        raise PreflightError("OpenSSL returned an unexpected certificate fingerprint")
    fingerprint = output.rsplit("=", 1)[1].replace(":", "").strip().lower()
    if not _HEX_SHA256.fullmatch(fingerprint):
        raise PreflightError("certificate does not have a valid SHA-256 fingerprint")
    return fingerprint


def verify_key_pair(cert_path: Path, key_path: Path) -> None:
    cert_public_pem = _run_openssl(
        ["x509", "-in", str(cert_path), "-pubkey", "-noout"]
    )
    cert_public_der = _run_openssl(
        ["pkey", "-pubin", "-outform", "DER"], input_bytes=cert_public_pem
    )
    key_public_der = _run_openssl(
        ["pkey", "-in", str(key_path), "-pubout", "-outform", "DER"]
    )
    if cert_public_der != key_public_der:
        raise PreflightError("certificate and private key do not form a matching pair")


def parse_allowlist(raw: str) -> set[str]:
    parts = [part.strip().lower() for part in raw.split(",")]
    if not parts or any(not _HEX_SHA256.fullmatch(part) for part in parts):
        raise PreflightError("fingerprint allowlist must contain comma-separated 64-character SHA-256 hex values")
    if len(set(parts)) != len(parts):
        raise PreflightError("fingerprint allowlist contains duplicate entries")
    return set(parts)


def check_allowlist(cert_path: Path, raw: str, expect: str) -> None:
    allowlist = parse_allowlist(raw)
    actual = certificate_fingerprint(cert_path)
    present = actual in allowlist
    if expect == "present" and not present:
        raise PreflightError("configured allowlist does not contain the expected client certificate")
    if expect == "absent" and present:
        raise PreflightError("negative-test certificate is present in the configured allowlist")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    pair_parser = subparsers.add_parser("verify-keypair")
    pair_parser.add_argument("--cert", required=True, type=Path)
    pair_parser.add_argument("--key", required=True, type=Path)
    pair_parser.add_argument("--label", required=True)

    allow_parser = subparsers.add_parser("check-allowlist")
    allow_parser.add_argument("--cert", required=True, type=Path)
    allow_parser.add_argument("--raw", required=True)
    allow_parser.add_argument("--expect", required=True, choices=("present", "absent"))
    allow_parser.add_argument("--label", required=True)

    args = parser.parse_args()
    try:
        if args.command == "verify-keypair":
            verify_key_pair(args.cert, args.key)
            print(f"OK: {args.label} certificate matches its private key")
        else:
            check_allowlist(args.cert, args.raw, args.expect)
            state = "present" if args.expect == "present" else "absent"
            print(f"OK: {args.label} fingerprint is {state} in its allowlist")
        return 0
    except (PreflightError, OSError, UnicodeError) as exc:
        print(f"ERROR: {args.label}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
