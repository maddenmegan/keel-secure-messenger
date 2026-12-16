#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 - "$ROOT_DIR/.github/workflows" <<'PY'
from pathlib import Path
import re
import sys

workflow_dir = Path(sys.argv[1])
files = sorted(workflow_dir.glob("*.yml")) + sorted(workflow_dir.glob("*.yaml"))
if not files:
    raise SystemExit("No GitHub Actions workflow files found")

pattern = re.compile(r"^\s*uses:\s*([^\s#]+)")
sha_ref = re.compile(r"^[^@]+@[0-9a-f]{40}$")
failures = []
for path in files:
    for line_number, line in enumerate(path.read_text().splitlines(), 1):
        match = pattern.match(line)
        if not match:
            continue
        ref = match.group(1)
        if ref.startswith("./"):
            continue
        if not sha_ref.fullmatch(ref):
            failures.append(f"{path.relative_to(workflow_dir.parent.parent)}:{line_number}: {ref}")

if failures:
    print("GitHub Actions references must use full 40-character commit SHAs:", file=sys.stderr)
    print("\n".join(failures), file=sys.stderr)
    raise SystemExit(1)
print(f"All GitHub Actions references are pinned to full commit SHAs ({len(files)} workflow files checked).")
PY
