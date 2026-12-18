# GameVerse Auditor

The source auditor for GameVerse. It lives **only** in this separate
repo — never in the main `Gameverse` repo or any product repo.

> **Source of truth (cutover done):** the split `GameVerse-*` repos are
> the source for their areas; deploy sources were repointed to them
> (verified 2026-12-17). The main `Gameverse` repo holds only
> docs/games/packages/scripts (pre-split tree at tag `monorepo-final`)
> and is not the live runtime or shipping source. Local edits in this
> checkout are not uploaded or deployed until the owner approves a
> publish; production deployment always needs that explicit approval.

Flow: Studio → backend (`gameverse-api`) → Auditor GitHub Action
(established open-source C++ tools run inside the owner's own Actions:
cppcheck, clang-tidy, gitleaks, osv, trivy, clamav, yara, …) → build →
report → backend → developer. Automatic per submission; no manual
Actions run per submission. Publish gate: auditor PASS + admin approval
required for new game versions. Secrets are set in Cloudflare/Actions
secret stores only, never committed and never in chat.

Full detail, gates, baselines, and honest limits:
[`SECURITY_AUDIT_README.md`](SECURITY_AUDIT_README.md) (its dated local-run
status section is historical; the live publish gate has since been
proven end to end through Studio).

## Run locally (Python 3 stdlib only, no installs)

```sh
python3 audit/scripts/validate-config.py .
python3 audit/tests/test_auditor.py
python3 audit/tests/test_audit_source.py
python3 audit/scripts/run-audit.py --mode standard   # reports in audit/reports/latest/
```

A tool that did not run is **INCOMPLETE, never PASS**; release audit
uses `--strict` so INCOMPLETE blocks release readiness.
