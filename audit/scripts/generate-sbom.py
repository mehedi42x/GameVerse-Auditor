#!/usr/bin/env python3
"""Print a CycloneDX SBOM for a target repo (package-lock.json based).

Delegates to audit_lib.generate_sbom so the CI artifact lists the real
components instead of an empty stub.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import audit_lib as A  # noqa: E402

root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
print(json.dumps(A.generate_sbom(root), indent=2))
