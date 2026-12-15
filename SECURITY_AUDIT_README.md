# GameVerse Ultimate A–Z C++20 Auditor

Continuous + incremental + full + scheduled + release auditing for the
GameVerse C++20 engine/SDK, merged with the existing `security.yml`
(ASan/UBSan, Cppcheck, Clang-Tidy, npm audit), root `.clang-tidy`, and
`native/fuzz/` LibFuzzer targets. Nothing existing was replaced.

## Run locally (Python 3 stdlib only, no installs)
```bash
python3 audit/scripts/validate-config.py .
python3 audit/tests/test_auditor.py
python3 audit/scripts/run-audit.py --mode standard   # reports in audit/reports/latest/
python3 audit/scripts/run-audit.py --mode full --write-baseline  # reviewed baseline only
```

## How it works
Built-in scanners always run: secret patterns (values never stored/printed),
custom C++ rules (GV-CPP), CMake rules, workflow rules, WASM `gv_*` import
allowlist + memory budget, archive traversal/executable checks. Findings are
fingerprinted (stable across line moves), deduplicated with evidence kept,
compared to `audit/baselines/baseline-manifest.json`, suppressions must expire,
and gates FAIL on new high+ findings. External tools (CodeQL, Cppcheck,
Clang-Tidy, Gitleaks, OSV, Trivy, ClamAV, YARA, CodeChecker) run in GitHub
Actions; **a tool that did not run is INCOMPLETE, never PASS** — release audit
uses `--strict` so INCOMPLETE blocks release readiness.

Outputs: `report.json`, `report.sarif`, `report.md`, `report.html`,
`sbom.cdx.json`, SQLite history `audit/reports/audit.db` (schema:
`audit/database/schema.sql`). Generated reports/DB are CI artifacts, not
committed. Docs: `docs/security/`.

## Honest status (2026-12-15 local run)
- Implemented + tested locally: config/policies/schemas, scripts, DB schema,
  built-in scanners, gates/baseline/suppressions, reports/SARIF/SBOM,
  self-tests (15), workflows (least-privilege), dependabot, CODEOWNERS.
- Baseline: 33 findings (2 high = fake test passwords in backend tests,
  baseline-tracked; 11 low cast-review; 20 info memcpy/file review).
- NOT verified locally (tools absent): CodeQL, Cppcheck, Clang-Tidy,
  Gitleaks, OSV, Trivy, ClamAV, YARA, CodeChecker, LibFuzzer run, TSan/MSan,
  Google Benchmark. CI workflows install/run the apt-available subset;
  CodeQL/Gitleaks/OSV/Trivy actions still need adding + plan-eligibility check.
- Tool versions are runner-resolved, not checksum-pinned yet; several licenses
  marked verify-* in `audit/config/tool-versions.yml` (offline, not re-verified).
- Manual GitHub settings still required: branch protection on `main`,
  required audit checks, Code Owners review, code-scanning enablement.
- Not production-ready until CI runs green and manual settings are done.
