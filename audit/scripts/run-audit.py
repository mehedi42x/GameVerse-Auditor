#!/usr/bin/env python3

"""Run the GameVerse auditor locally or in CI. Stdlib only.
Usage: run-audit.py [--root .] [--mode standard|incremental|full|deep|release]
                    [--out audit/reports/latest] [--db audit/reports/audit.db]
                    [--baseline audit/baselines/baseline-manifest.json]
                    [--write-baseline] [--no-db]
Exit 1 if a blocking gate FAILs. INCOMPLETE gates are reported, not hidden;
use --strict to also fail on INCOMPLETE (release workflow does)."""
import argparse, json, sys, uuid
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import audit_lib as A

EXTERNAL = [("codeql","codeql"),("cppcheck","cppcheck"),("clang_tidy","clang-tidy"),
  ("clang_analyzer","scan-build"),("codechecker","CodeChecker"),("gitleaks","gitleaks"),
  ("osv_scanner","osv-scanner"),("trivy","trivy"),("clamav","clamscan"),("yara","yara")]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="."); ap.add_argument("--mode", default="standard")
    ap.add_argument("--out", default="audit/reports/latest")
    ap.add_argument("--db", default="audit/reports/audit.db")
    ap.add_argument("--baseline", default="audit/baselines/baseline-manifest.json")
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--no-db", action="store_true"); ap.add_argument("--strict", action="store_true")
    a = ap.parse_args(); root = Path(a.root).resolve(); out = root/a.out
    out.mkdir(parents=True, exist_ok=True)
    run = {"audit_id": str(uuid.uuid4()), "audit_mode": a.mode,
           "started_at": A.now_iso(), "repository": "mehedi42x/Gameverse",
           "trigger_type": "local", **A.git_info(root)}
    findings, jobs = [], []
    def job(name, fn):
        st = A.now_iso()
        try:
            got = fn(); findings.extend(got)
            jobs.append({"job_name": name, "job_status": "completed",
                         "started_at": st, "completed_at": A.now_iso(),
                         "exit_code": 0, "finding_count": len(got)})
        except Exception as e:
            jobs.append({"job_name": name, "job_status": "failed", "started_at": st,
                         "completed_at": A.now_iso(), "exit_code": 1,
                         "finding_count": 0, "error_summary": str(e)[:300]})
    job("secret_scan", lambda: A.scan_secrets(root, root))
    job("custom_cpp", lambda: A.scan_text_rules(root/"native", root,
        {".cpp",".hpp",".h",".cc"}, A.CPP_RULES, "gv-custom-cpp") +
        A.scan_text_rules(root/"games", root, {".cpp",".hpp"}, A.CPP_RULES, "gv-custom-cpp"))
    job("cmake_rules", lambda: A.scan_text_rules(root/"native", root,
        {".txt",".cmake"}, A.CMAKE_RULES, "gv-custom-cmake", "build"))
    job("workflow_rules", lambda: A.scan_text_rules(root/".github/workflows", root,
        {".yml",".yaml"}, A.WORKFLOW_RULES, "gv-custom-workflow"))
    wasm = []
    for p in A.iter_files(root, {".wasm"}):
        if "audit/tests/fixtures" in str(p): continue
        wasm += A.check_wasm(p.read_bytes(), str(p.relative_to(root)))
    jobs.append({"job_name": "wasm_policy", "job_status": "completed",
                 "started_at": A.now_iso(), "completed_at": A.now_iso(),
                 "exit_code": 0, "finding_count": len(wasm),
                 "error_summary": "" if wasm or list(A.iter_files(root,{".wasm"}))
                                  else "no .wasm modules in repo (policy still enforced on upload)"})
    findings += wasm
    for job_name, exe in EXTERNAL:
        avail = A.tool_available(exe)
        jobs.append({"job_name": job_name,
          "job_status": "completed" if avail else "not_available",
          "started_at": A.now_iso(), "completed_at": A.now_iso(),
          "exit_code": 0 if avail else None, "finding_count": 0,
          "error_summary": "" if avail else
            f"{exe} not installed in this environment; CI workflow installs it. NOT a pass."})
    # build/test/benchmark jobs are run by their own workflows; record honestly
    for name in ("build","unit_tests","fuzz","benchmarks"):
        jobs.append({"job_name": name, "job_status": "not_available",
          "started_at": A.now_iso(), "completed_at": A.now_iso(), "exit_code": None,
          "finding_count": 0,
          "error_summary": "run by cpp/security/audit workflows, not by run-audit.py"})
    findings = A.dedupe(findings)
    supp_path = root/"audit/suppressions/approved-suppressions.yml"
    if supp_path.exists():
        findings = A.apply_suppressions(findings,
            (A.load_yaml(supp_path) or {}).get("suppressions") or [])
    baseline_fps = []
    bp = root/a.baseline
    if bp.exists():
        baseline_fps = json.loads(bp.read_text()).get("fingerprints", [])
    findings, fixed = A.compare_baseline(findings, baseline_fps,
                                         full_audit=a.mode in ("full","deep","release"))
    gates, overall = A.evaluate_gates(findings, jobs)
    run.update({"overall_gate_status": overall, "completed_at": A.now_iso(),
                "status": "completed", "fixed_fingerprints": fixed})
    (out/"report.json").write_text(json.dumps(
        {"run": run, "jobs": jobs, "gates": gates, "findings": findings}, indent=2))
    (out/"report.sarif").write_text(json.dumps(A.to_sarif(findings), indent=2))
    (out/"report.md").write_text(A.to_markdown(run, findings, gates))
    (out/"report.html").write_text(A.to_html(run, findings, gates))
    (out/"sbom.cdx.json").write_text(json.dumps(A.generate_sbom(root), indent=2))
    if a.write_baseline:
        bp.parent.mkdir(parents=True, exist_ok=True)
        bp.write_text(json.dumps({"version": 1, "generated_at": A.now_iso(),
          "commit_sha": run.get("commit_sha",""), "audit_mode": a.mode,
          "note": "Reviewed baseline; new findings gate, existing are tracked.",
          "fingerprints": sorted(f["fingerprint"] for f in findings)}, indent=2))
    if not a.no_db:
        schema = root/"audit/database/schema.sql"
        if schema.exists():
            conn = A.db_init(root/a.db, schema)
            A.db_record(conn, run, jobs, findings, gates); conn.close()
    print(A.to_markdown(run, findings, gates))
    if overall == "FAIL" or (a.strict and overall == "INCOMPLETE"): return 1
    return 0
if __name__ == "__main__": raise SystemExit(main())
