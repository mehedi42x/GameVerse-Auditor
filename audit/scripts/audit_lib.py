"""GameVerse A-Z C++20 Auditor core library. Python stdlib only.

Honest scope: this is the local/CI orchestration, normalization, gating and
reporting layer. External analyzers (CodeQL, Cppcheck, Clang-Tidy, Gitleaks,
OSV-Scanner, Trivy, ClamAV, YARA, CodeChecker) run in GitHub Actions where
installed; when a tool is absent its job is recorded INCOMPLETE, never PASS.
Built-in scanners here (secrets, custom C++/CMake/workflow rules, WASM import
policy, archive paths) always run and need no third-party packages.
"""
from __future__ import annotations
import hashlib, html, json, os, re, sqlite3, struct, subprocess, sys, uuid
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_INT = {s: i for i, s in enumerate(SEVERITIES)}
CATEGORIES = {"security","memory_safety","undefined_behavior","concurrency",
  "correctness","performance","dependency","malware","secret_exposure",
  "wasm","build","maintainability"}
# Central severity normalization (audit/config/severity-policy.yml mirrors this)
SEV_ALIASES = {"error":"high","warning":"medium","warn":"medium","note":"low",
  "style":"low","information":"info","inconclusive":"low","performance":"low",
  "portability":"low","critical":"critical","high":"high","medium":"medium",
  "low":"low","info":"info","none":"info"}

def now_iso(): return datetime.now(timezone.utc).isoformat()
def sha256_bytes(b): return hashlib.sha256(b).hexdigest()
def sha256_file(p): return sha256_bytes(Path(p).read_bytes())
def norm_sev(s): return SEV_ALIASES.get(str(s).strip().lower(), "medium")

# ---------- minimal YAML subset parser (maps, lists, scalars; our configs) --
def _scalar(v):
    v = v.strip()
    if v in ("", "~", "null"): return None
    if v.lower() in ("true","yes"): return True
    if v.lower() in ("false","no"): return False
    if (v[0], v[-1]) in (('"','"'), ("'","'")) and len(v) > 1: return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        return [_scalar(x) for x in inner.split(",")] if inner else []
    try: return int(v)
    except ValueError: pass
    try: return float(v)
    except ValueError: return v

def parse_yaml(text):
    lines = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"): continue
        stripped = raw.split(" #", 1)[0].rstrip() if " #" in raw else raw.rstrip()
        if not stripped.strip(): continue
        lines.append((len(stripped) - len(stripped.lstrip()), stripped.strip()))
    pos = 0
    def block(indent):
        nonlocal pos
        if pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("- "):
            out = []
            while pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("- "):
                item = lines[pos][1][2:]; pos += 1
                if ":" in item and not item.startswith(('"',"'")):
                    k, v = item.split(":", 1); d = {k.strip(): _scalar(v) if v.strip() else None}
                    if pos < len(lines) and lines[pos][0] > indent:
                        sub = block(lines[pos][0])
                        if isinstance(sub, dict): d.update(sub)
                    out.append(d)
                else: out.append(_scalar(item))
            return out
        out = {}
        while pos < len(lines) and lines[pos][0] == indent and not lines[pos][1].startswith("- "):
            k, _, v = lines[pos][1].partition(":"); pos += 1
            if v.strip(): out[k.strip()] = _scalar(v)
            elif pos < len(lines) and lines[pos][0] > indent: out[k.strip()] = block(lines[pos][0])
            else: out[k.strip()] = None
        return out
    return block(lines[0][0]) if lines else {}

def load_yaml(path): return parse_yaml(Path(path).read_text(encoding="utf-8"))

# ---------- findings ----------
def fingerprint(analyzer, rule, path, line_text=""):
    # Stable across line movement: path+rule+normalized source text, no line no.
    norm = re.sub(r"\s+", " ", line_text.strip())[:200]
    return sha256_bytes(f"{analyzer}|{rule}|{path}|{norm}".encode())[:32]

def finding(analyzer, rule, title, severity, category, path, line=0,
            description="", remediation="", cwe="", confidence="medium",
            line_text=""):
    assert category in CATEGORIES, category
    return {"finding_id": str(uuid.uuid4()), "analyzer_name": analyzer,
      "analyzer_rule_id": rule, "fingerprint": fingerprint(analyzer, rule, path, line_text or title),
      "title": title, "description": description, "category": category,
      "severity": norm_sev(severity), "confidence": confidence, "cwe_id": cwe,
      "file_path": str(path), "start_line": int(line), "end_line": int(line),
      "status": "new", "remediation": remediation, "external_reference": ""}

def dedupe(findings):
    """Merge exact fingerprints; keep all analyzer evidence in `evidence`."""
    by = {}
    for f in findings:
        fp = f["fingerprint"]
        if fp in by:
            by[fp].setdefault("evidence", []).append(
                {"analyzer": f["analyzer_name"], "rule": f["analyzer_rule_id"]})
            if SEV_INT[f["severity"]] > SEV_INT[by[fp]["severity"]]:
                by[fp]["severity"] = f["severity"]
        else:
            f = dict(f); f["evidence"] = [{"analyzer": f["analyzer_name"],
                                            "rule": f["analyzer_rule_id"]}]
            by[fp] = f
    return sorted(by.values(), key=lambda x: (-SEV_INT[x["severity"]],
                                               x["file_path"], x["start_line"]))

def apply_suppressions(findings, suppressions, today=None):
    today = today or datetime.now(timezone.utc).date().isoformat()
    active = {}
    for s in suppressions or []:
        if not isinstance(s, dict): continue
        if s.get("expires_at") and str(s["expires_at"]) < today: continue  # expired
        if s.get("fingerprint"): active[s["fingerprint"]] = s
    for f in findings:
        if f["fingerprint"] in active:
            f["status"] = "accepted_risk"
            f["suppression"] = active[f["fingerprint"]].get("justification", "")
    return findings

def compare_baseline(findings, baseline_fps, full_audit=False):
    base = set(baseline_fps or [])
    for f in findings:
        if f["status"] == "accepted_risk": continue
        f["status"] = "existing" if f["fingerprint"] in base else "new"
    fixed = []
    if full_audit:  # only a full comparable audit may close findings
        cur = {f["fingerprint"] for f in findings}
        fixed = sorted(base - cur)
    return findings, fixed

# ---------- gates ----------
GATE_DEFS = [
 ("secret_exposure", lambda f: f["category"] == "secret_exposure", "high"),
 ("critical_security", lambda f: f["category"] == "security", "critical"),
 ("high_security", lambda f: f["category"] == "security", "high"),
 ("memory_safety", lambda f: f["category"] in ("memory_safety","undefined_behavior"), "high"),
 ("dependency", lambda f: f["category"] == "dependency", "high"),
 ("wasm", lambda f: f["category"] == "wasm", "high"),
 ("malware", lambda f: f["category"] == "malware", "high"),
]
def evaluate_gates(findings, jobs=None, policy=None, baseline_fps=None):
    """Blocking = new (non-baseline, non-suppressed) findings at/above gate sev.
    Jobs that did not run make their gate INCOMPLETE, never PASS."""
    policy = policy or {}
    gates = []
    live = [f for f in findings if f["status"] not in ("accepted_risk", "existing")]
    for name, pred, minsev in GATE_DEFS:
        bad = [f for f in live if pred(f) and SEV_INT[f["severity"]] >= SEV_INT[minsev]]
        gates.append({"gate_name": name, "status": "FAIL" if bad else "PASS",
                      "blocking": True, "failure_count": len(bad),
                      "summary": f"{len(bad)} new finding(s) >= {minsev}"})
    for name, jobnames in [("build", ["build"]), ("unit_test", ["unit_tests"]),
                           ("fuzz", ["fuzz"]), ("performance", ["benchmarks"]),
                           ("static_analysis", ["cppcheck","clang_tidy","codeql"])]:
        rel = [j for j in (jobs or []) if j["job_name"] in jobnames]
        if not rel or all(j["job_status"] in ("skipped","not_available") for j in rel):
            st, summ = "INCOMPLETE", "required job(s) did not run: " + ",".join(jobnames)
        elif any(j["job_status"] == "failed" for j in rel):
            st, summ = "FAIL", "job failed"
        else: st, summ = "PASS", "job(s) completed"
        gates.append({"gate_name": name, "status": st, "blocking": name != "performance",
                      "failure_count": 1 if st == "FAIL" else 0, "summary": summ})
    overall = "FAIL" if any(g["blocking"] and g["status"] == "FAIL" for g in gates) else \
              ("INCOMPLETE" if any(g["status"] == "INCOMPLETE" for g in gates) else "PASS")
    return gates, overall

# ---------- built-in scanners ----------
SECRET_RULES = [
 ("GV-SECRET-001", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical", "Private key material"),
 ("GV-SECRET-002", re.compile(r"\bghp_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "critical", "GitHub token pattern"),
 ("GV-SECRET-003", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical", "AWS access key pattern"),
 ("GV-SECRET-004", re.compile(r"(?i)\b(?:api[_-]?key|client[_-]?secret|password|passwd)\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']"), "high", "Hardcoded credential assignment"),
 ("GV-SECRET-005", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"), "critical", "API secret key pattern"),
]
CPP_RULES = [
 ("GV-CPP-001", re.compile(r"\b(strcpy|strcat|gets|sprintf|vsprintf)\s*\("), "high","memory_safety","CWE-120","Unsafe unbounded C string function","Use std::string / std::format / bounded alternatives."),
 ("GV-CPP-002", re.compile(r"\b(system|popen)\s*\("), "high","security","CWE-78","Shell command execution","Avoid shell; use direct APIs with validated args."),
 ("GV-CPP-003", re.compile(r"\b(malloc|calloc|realloc|alloca)\s*\("), "medium","memory_safety","CWE-401","Manual allocation","Prefer RAII containers / smart pointers."),
 ("GV-CPP-004", re.compile(r"\breinterpret_cast\s*<"), "low","correctness","CWE-704","reinterpret_cast (review aliasing/alignment)","Justify or use std::bit_cast / memcpy with bounds."),
 ("GV-CPP-005", re.compile(r"\bconst_cast\s*<"), "low","correctness","CWE-704","const_cast (review const correctness)","Remove const_cast where possible."),
 ("GV-CPP-006", re.compile(r"\bmemcpy\s*\("), "info","memory_safety","CWE-120","memcpy call (verify bounds)","Verify destination capacity and length source."),
 ("GV-CPP-007", re.compile(r"\bgoto\s+\w+\s*;"), "low","maintainability","","goto statement","Prefer structured control flow."),
 ("GV-CPP-008", re.compile(r"\bdelete\s*\[\s*\]|\bdelete\s+\w+\s*;"), "low","memory_safety","CWE-415","Manual delete (ownership review)","Prefer unique_ptr/shared_ptr."),
 ("GV-CPP-009", re.compile(r"std::(thread|async)\b"), "info","concurrency","CWE-366","Thread creation (review lifetime/sync)","Ensure join/detach policy and shared-state sync."),
 ("GV-CPP-010", re.compile(r"\b(fopen|open|ifstream|ofstream)\s*\("), "info","security","CWE-22","File access (validate path is not user-controlled)","Validate/canonicalize paths; sandbox developer code."),
]
CMAKE_RULES = [
 ("GV-CMAKE-001", re.compile(r"execute_process\s*\("), "medium","build","CWE-78","execute_process in CMake","Review command and inputs."),
 ("GV-CMAKE-002", re.compile(r"file\s*\(\s*DOWNLOAD"), "high","build","CWE-494","Download at configure time without hash check","Pin URL + EXPECTED_HASH."),
 ("GV-CMAKE-003", re.compile(r"-w\b|/W0\b|Wno-error"), "medium","build","","Compiler warnings suppressed","Do not silence warnings globally."),
]
WORKFLOW_RULES = [
 ("GV-WF-001", re.compile(r"pull_request_target"), "high","security","CWE-862","pull_request_target (never run untrusted code with secrets)","Use pull_request for untrusted code."),
 ("GV-WF-002", re.compile(r"permissions:\s*write-all"), "high","security","","write-all workflow permissions","Use least-privilege permissions."),
 ("GV-WF-003", re.compile(r"\$\{\{\s*github\.event\.(issue|pull_request|comment)\.[^}]*\}\}.*$", re.M), "medium","security","CWE-78","Untrusted event text interpolated (script injection risk)","Pass via env: and quote."),
 ("GV-WF-004", re.compile(r"uses:\s*[\w.-]+/[\w.-]+@(main|master|latest)\b"), "medium","dependency","","Action pinned to moving ref","Pin actions to a version tag or SHA."),
 ("GV-WF-005", re.compile(r"curl[^\n]*\|\s*(ba)?sh"), "high","security","CWE-494","curl | sh in workflow","Download, verify checksum, then run."),
]
SKIP_DIRS = {".git","node_modules","build","build-sec","dist",".wrangler","target"}
def iter_files(root, exts, max_bytes=2_000_000):
    root = Path(root)
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            p = Path(dirpath) / name
            if exts and p.suffix not in exts: continue
            try:
                if p.stat().st_size > max_bytes: continue
            except OSError: continue
            yield p

def scan_text_rules(root, rel_root, exts, rules, analyzer, category_default="security"):
    out = []
    for p in iter_files(root, exts):
        try: text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError: continue
        rel = str(p.relative_to(rel_root)) if str(p).startswith(str(rel_root)) else str(p)
        for i, line in enumerate(text.splitlines(), 1):
            code = line.split("//")[0] if analyzer == "gv-custom-cpp" else line
            for rule in rules:
                rid, rx, sev = rule[0], rule[1], rule[2]
                cat = rule[3] if len(rule) > 3 and rule[3] in CATEGORIES else category_default
                cwe = rule[4] if len(rule) > 4 else ""
                title = rule[5] if len(rule) > 5 else rid
                remed = rule[6] if len(rule) > 6 else ""
                if rx.search(code):
                    out.append(finding(analyzer, rid, title, sev, cat, rel, i,
                        description=f"{title} at {rel}:{i} (source text redacted in reports)",
                        remediation=remed, cwe=cwe, line_text=line))
    return out

def scan_secrets(root, rel_root):
    out = []
    for p in iter_files(root, None):
        if p.suffix in (".png",".jpg",".webp",".ico",".wasm",".apk",".gz",".zip"): continue
        if "audit/tests/" in str(p): continue  # fake fixtures/tests, tested separately
        try: text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError: continue
        rel = str(p.relative_to(rel_root)) if str(p).startswith(str(rel_root)) else str(p)
        for i, line in enumerate(text.splitlines(), 1):
            if "EXAMPLE" in line or "fake" in line.lower() or "placeholder" in line.lower(): continue
            for rid, rx, sev, title in SECRET_RULES:
                if rx.search(line):
                    out.append(finding("gv-secret-scan", rid, title, sev,
                        "secret_exposure", rel, i, cwe="CWE-798",
                        description="Secret-like value detected; value is never stored or printed.",
                        remediation="Rotate the credential, move to a secret store, purge history.",
                        line_text=rid + rel))  # fingerprint without the secret
    return out

# ---------- WASM policy check ----------
WASM_ALLOWED_IMPORT_MODULES = {"gv", "env"}  # env only for gv_* host fns, checked below
def _leb(data, off):
    result = shift = 0
    while True:
        if off >= len(data): raise ValueError("truncated LEB128")
        b = data[off]; off += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80): return result, off
        shift += 7
        if shift > 63: raise ValueError("LEB128 too long")
def _wasm_name(data, off):
    n, off = _leb(data, off)
    if off + n > len(data): raise ValueError("truncated name")
    return data[off:off+n].decode("utf-8", "replace"), off + n
def check_wasm(data, path="module.wasm", allowed_prefixes=("gv_", "gv.")):
    """Validate magic/version, parse imports; flag non-allowlisted host imports."""
    out = []
    if len(data) < 8 or data[:4] != b"\x00asm":
        return [finding("gv-wasm", "GV-WASM-001", "Invalid WASM magic", "high",
                        "wasm", path, description="Not a WebAssembly binary.")]
    version = struct.unpack("<I", data[4:8])[0]
    if version != 1:
        out.append(finding("gv-wasm", "GV-WASM-002", f"Unsupported WASM version {version}",
                           "medium", "wasm", path))
    off = 8
    try:
        while off < len(data):
            sec = data[off]; off += 1
            size, off = _leb(data, off)
            end = off + size
            if end > len(data): raise ValueError("section overruns file")
            if sec == 2:  # import section
                count, p = _leb(data, off)
                for _ in range(count):
                    mod, p = _wasm_name(data, p); name, p = _wasm_name(data, p)
                    kind = data[p]; p += 1
                    if kind == 0: _, p = _leb(data, p)
                    elif kind == 1: p += 1; fl = data[p-1]; _, p = _leb(data, p)
                    elif kind == 2:
                        fl = data[p]; p += 1; _, p = _leb(data, p)
                        if fl & 1: _, p = _leb(data, p)
                    elif kind == 3: p += 2
                    else: raise ValueError(f"bad import kind {kind}")
                    ok = mod in WASM_ALLOWED_IMPORT_MODULES and \
                         any(name.startswith(a) for a in allowed_prefixes)
                    if not ok:
                        out.append(finding("gv-wasm", "GV-WASM-003",
                            f"Forbidden WASM import {mod}.{name}", "critical", "wasm",
                            path, description="Developer modules may only import gv_* SDK host functions.",
                            remediation="Remove the import; use the GameVerse SDK allowlist.",
                            line_text=f"{mod}.{name}"))
            if sec == 5:  # memory section: flag huge initial memory (>256 pages=16MiB)
                count, p = _leb(data, off)
                for _ in range(count):
                    fl = data[p]; p += 1; init, p = _leb(data, p)
                    if fl & 1: _, p = _leb(data, p)
                    if init > 256:
                        out.append(finding("gv-wasm", "GV-WASM-004",
                            f"WASM initial memory {init} pages exceeds 256-page budget",
                            "high", "wasm", path))
            off = end
    except (ValueError, IndexError) as e:
        out.append(finding("gv-wasm", "GV-WASM-005", f"Malformed WASM: {e}",
                           "high", "wasm", path))
    return out

def check_archive_paths(names, path="archive"):
    out = []
    for n in names:
        if n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in Path(n).parts:
            out.append(finding("gv-archive", "GV-ARC-001",
                f"Unsafe archive path: {n}", "critical", "security", path,
                cwe="CWE-22", remediation="Reject traversal/absolute paths on extraction.",
                line_text=n))
        if Path(n).suffix.lower() in (".exe",".dll",".so",".dylib",".apk",".sh",".bat"):
            out.append(finding("gv-archive", "GV-ARC-002",
                f"Executable in game archive: {n}", "high", "security", path,
                remediation="Developer packages must not contain native executables.",
                line_text=n))
    return out

# ---------- SBOM ----------
def generate_sbom(root):
    comps = []
    lock = Path(root) / "package-lock.json"
    if lock.exists():
        try:
            data = json.loads(lock.read_text())
            for name, meta in (data.get("packages") or {}).items():
                if not name or not isinstance(meta, dict): continue
                comps.append({"type": "library", "name": name.replace("node_modules/",""),
                    "version": meta.get("version",""), "purl":
                    f"pkg:npm/{name.replace('node_modules/','')}@{meta.get('version','')}",
                    "licenses": [{"license": {"id": meta["license"]}}] if meta.get("license") else []})
        except (ValueError, OSError): pass
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": now_iso(),
                         "component": {"type": "application", "name": "GameVerse"}},
            "components": sorted(comps, key=lambda c: c["name"])}

# ---------- reports ----------
def to_sarif(findings, tool="GameVerseAuditor"):
    rules, seen = [], set()
    for f in findings:
        if f["analyzer_rule_id"] not in seen:
            seen.add(f["analyzer_rule_id"])
            rules.append({"id": f["analyzer_rule_id"], "name": f["analyzer_rule_id"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"] or f["title"]},
                "help": {"text": f["remediation"] or "See audit policies."}})
    level = {"critical":"error","high":"error","medium":"warning","low":"note","info":"note"}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
      "runs": [{"tool": {"driver": {"name": tool, "version": "1.0.0", "rules": rules}},
        "results": [{"ruleId": f["analyzer_rule_id"], "level": level[f["severity"]],
          "message": {"text": f"{f['title']} [{f['severity']}/{f['category']}] {f['description']}"},
          "partialFingerprints": {"gvFingerprint": f["fingerprint"]},
          "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f["file_path"]},
            "region": {"startLine": max(1, f["start_line"])}}}]} for f in findings]}]}

def to_markdown(run, findings, gates):
    by_sev = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    lines = [f"# GameVerse Audit Report", "",
      f"- Audit: `{run['audit_id']}` mode={run['audit_mode']} commit=`{run.get('commit_sha','')}`",
      f"- Overall gate: **{run['overall_gate_status']}**  Started: {run['started_at']}",
      f"- Findings: {len(findings)} " + " ".join(f"{s}={by_sev[s]}" for s in reversed(SEVERITIES)), "",
      "## Gates", "", "| Gate | Status | Blocking | Detail |", "|---|---|---|---|"]
    lines += [f"| {g['gate_name']} | {g['status']} | {g['blocking']} | {g['summary']} |" for g in gates]
    lines += ["", "## Findings (new/existing, secrets redacted)", ""]
    for f in findings[:200]:
        lines.append(f"- **{f['severity']}** `{f['analyzer_rule_id']}` {f['title']} — "
                     f"{f['file_path']}:{f['start_line']} ({f['status']})")
    if len(findings) > 200: lines.append(f"- … {len(findings)-200} more in JSON report")
    lines += ["", "Skipped/unavailable tools are INCOMPLETE, never PASS. "
              "See docs/security/REPORTS.md."]
    return "\n".join(lines) + "\n"

def to_html(run, findings, gates):
    rows = "".join(f"<tr><td>{html.escape(g['gate_name'])}</td><td>{g['status']}</td>"
                   f"<td>{html.escape(g['summary'])}</td></tr>" for g in gates)
    frows = "".join(f"<tr><td>{f['severity']}</td><td>{html.escape(f['analyzer_rule_id'])}</td>"
                    f"<td>{html.escape(f['title'])}</td><td>{html.escape(f['file_path'])}:{f['start_line']}</td>"
                    f"<td>{f['status']}</td></tr>" for f in findings[:500])
    return (f"<!doctype html><html><head><meta charset='utf-8'>"
      f"<title>GameVerse Audit {run['audit_id']}</title>"
      f"<style>body{{font-family:system-ui;margin:2rem}}table{{border-collapse:collapse}}"
      f"td,th{{border:1px solid #ccc;padding:4px 8px}}</style></head><body>"
      f"<h1>GameVerse Audit Report</h1><p>Mode {run['audit_mode']} · commit "
      f"{html.escape(str(run.get('commit_sha','')))} · overall <b>{run['overall_gate_status']}</b></p>"
      f"<h2>Gates</h2><table><tr><th>Gate</th><th>Status</th><th>Detail</th></tr>{rows}</table>"
      f"<h2>Findings ({len(findings)})</h2><table><tr><th>Severity</th><th>Rule</th>"
      f"<th>Title</th><th>Location</th><th>Status</th></tr>{frows}</table>"
      f"<p>Secret values are never included. Skipped tools = INCOMPLETE.</p></body></html>")

# ---------- database ----------
def db_init(db_path, schema_path):
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(Path(schema_path).read_text())
    conn.commit(); return conn

def db_record(conn, run, jobs, findings, gates):
    with conn:
        conn.execute("""INSERT OR REPLACE INTO audit_runs VALUES
          (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
          (run["audit_id"], run.get("repository",""), run.get("commit_sha",""),
           run.get("base_commit_sha",""), run.get("branch",""),
           run.get("pull_request_number"), run.get("trigger_type","local"),
           run["audit_mode"], run["started_at"], run.get("completed_at"),
           run.get("workflow_run_id",""), run.get("workflow_run_attempt",1),
           run.get("status","completed"), run["overall_gate_status"],
           run.get("configuration_version","1"), run.get("toolchain_version",""),
           run.get("source_tree_hash",""), run.get("report_artifact_reference","")))
        for j in jobs:
            conn.execute("""INSERT INTO audit_jobs
              (job_id,audit_id,tool_id,job_name,job_status,started_at,completed_at,
               exit_code,finding_count,artifact_reference,error_summary)
              VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
              (j.get("job_id", str(uuid.uuid4())), run["audit_id"], j.get("tool_id"),
               j["job_name"], j["job_status"], j.get("started_at"), j.get("completed_at"),
               j.get("exit_code"), j.get("finding_count",0),
               j.get("artifact_reference",""), j.get("error_summary","")))
        for f in findings:
            conn.execute("""INSERT INTO audit_findings
              (finding_id,audit_id,analyzer_name,analyzer_rule_id,fingerprint,title,
               description,category,severity,confidence,cwe_id,file_path,start_line,
               end_line,commit_sha,status,first_detected_at,last_detected_at,
               remediation,external_reference) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (f["finding_id"], run["audit_id"], f["analyzer_name"], f["analyzer_rule_id"],
               f["fingerprint"], f["title"], f["description"], f["category"],
               f["severity"], f["confidence"], f["cwe_id"], f["file_path"],
               f["start_line"], f["end_line"], run.get("commit_sha",""), f["status"],
               now_iso(), now_iso(), f["remediation"], f["external_reference"]))
        for g in gates:
            conn.execute("""INSERT INTO audit_gates
              (gate_id,audit_id,gate_name,status,blocking,failure_count,evaluated_at,
               policy_version,summary) VALUES (?,?,?,?,?,?,?,?,?)""",
              (str(uuid.uuid4()), run["audit_id"], g["gate_name"], g["status"],
               1 if g["blocking"] else 0, g["failure_count"], now_iso(), "1", g["summary"]))

def git_info(root):
    def g(*a):
        try: return subprocess.run(["git","-C",str(root),*a], capture_output=True,
                                   text=True, timeout=10).stdout.strip()
        except Exception: return ""
    sha = g("rev-parse","HEAD")
    return {"commit_sha": sha if re.fullmatch(r"[0-9a-f]{40}", sha) else "",
            "branch": g("rev-parse","--abbrev-ref","HEAD")}

def tool_available(name):
    from shutil import which
    return which(name) is not None
