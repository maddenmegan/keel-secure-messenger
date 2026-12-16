#!/usr/bin/env python3
"""Fail-closed validation for the four disposable mTLS acceptance databases."""
from __future__ import annotations

import os
import sys
from urllib.parse import parse_qsl, unquote, urlsplit

NAMES = (
    "KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL",
    "KEEL_WITNESS_DATABASE_URL",
    "KEEL_ACCOUNT_ANCHOR_DATABASE_URL",
    "KEEL_ANCHOR_DATABASE_URL",
)
ALLOWED_SSL_MODES = {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}


def database_identity(raw: str) -> tuple[str, int, str, str]:
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("empty URL or control character")
    parsed = urlsplit(raw)
    if parsed.scheme not in ("postgres", "postgresql"):
        raise ValueError("unsupported scheme")
    if parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("non-loopback host")
    if parsed.fragment:
        raise ValueError("fragments are not permitted")
    try:
        port = parsed.port or 5432
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    if not 1 <= port <= 65535:
        raise ValueError("invalid port")
    username = unquote(parsed.username or "")
    if not username:
        raise ValueError("missing username")
    database = unquote(parsed.path[1:]) if parsed.path.startswith("/") else ""
    if not database or "/" in database or not database.endswith("_test") or database == "_test":
        raise ValueError("database must be one *_test name")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in username + database):
        raise ValueError("invalid identity field")

    # libpq URI query parameters can override URI authority values (notably
    # host/hostaddr/service). Permit only sslmode so loopback validation cannot
    # be bypassed by a query-string connection override.
    params = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True)
    if any(key != "sslmode" or value not in ALLOWED_SSL_MODES for key, value in params):
        raise ValueError("unsupported libpq URI parameter")
    if len(params) > 1:
        raise ValueError("duplicate query parameter")
    return parsed.hostname, port, database, username


def validate(values: dict[str, str]) -> None:
    identities = [database_identity(values[name]) for name in NAMES]
    if len({(host, port, database) for host, port, database, _ in identities}) != 4:
        raise ValueError("database targets are not distinct")
    if len({username for _, _, _, username in identities}) != 4:
        raise ValueError("runtime usernames are not distinct")


def main() -> int:
    try:
        validate({name: os.environ.get(name, "") for name in NAMES})
    except (ValueError, KeyError) as exc:
        print(f"invalid mTLS database URL configuration: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
