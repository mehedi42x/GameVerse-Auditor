#!/usr/bin/env python3
"""Runtime checks for the GameVerse auditor. Python 3.10+ stdlib only.

Hard rule: NEVER execute untrusted code or binaries. This script only
  1. syntax/sanitizer-compiles untrusted C/C++ translation units
     (`-fsyntax-only -fsanitize=address,undefined`; no linking, no running),
  2. builds and runs an AUDITOR-OWNED test/fuzz harness (embedded below,
     written by us, fed deterministic seed inputs) to prove the ASan/UBSan
     runtime on the runner actually works, and
  3. statically inspects .wasm files (magic, sections, import names).
A clean sanitizer *compile* is not proof the game is memory-safe at
runtime; that limitation is stated in every result.

Subcommands (all write JSON {status, reason, findings, details}):
  sanitizer --root DIR --out FILE   (1) + (2)
  wasm      --root DIR --out FILE   (3)
Exit 0 = check completed, 2 = skipped (nothing to check / no compiler),
1 = check failed to run. Findings never make the exit code non-zero;
the gate job decides the verdict from findings + tool status.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CPP_EXTS = {".cpp", ".cc", ".cxx", ".c"}
SKIP_DIRS = {".git", "node_modules", "build", "dist", "target",
             "__pycache__"}
MAX_FILES = 50
COMPILE_TIMEOUT = 60
HARNESS_TIMEOUT = 30

# Auditor-owned harness: bounded parser over stdin bytes. It is our code,
# compiled with ASan/UBSan and run on deterministic seeds only. It exists
# to verify the sanitizer runtime works, NOT to fuzz untrusted code.
HARNESS_SOURCE = r"""
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>
// Bounded checksum over input; no out-of-bounds access by construction.
static uint32_t checksum(const uint8_t* data, size_t len) {
    uint32_t acc = 2166136261u;
    for (size_t i = 0; i < len; ++i) { acc ^= data[i]; acc *= 16777619u; }
    return acc;
}
int main() {
    std::vector<uint8_t> buf(65536);
    size_t n = std::fread(buf.data(), 1, buf.size(), stdin);
    std::printf("%u\n", checksum(buf.data(), n));
    return 0;
}
"""
HARNESS_SEEDS = [b"", b"gameverse", bytes(range(256)), b"\x00" * 4096,
                 b"A" * 65536]


def finding(rule, title, severity, path, description=""):
    return {"tool": "sanitizer", "rule_id": rule, "title": title,
            "severity": severity, "category": "memory_safety",
            "file_path": path, "start_line": 0,
            "description": description, "remediation": "",
            "fingerprint": f"{rule}:{path}"}


def find_cpp_sources(root, limit=MAX_FILES):
    root = Path(root)
    out = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS
                   and not os.path.islink(os.path.join(dirpath, d))]
        for name in sorted(files):
            path = Path(dirpath) / name
            if path.suffix.lower() in CPP_EXTS and not path.is_symlink():
                out.append(path)
                if len(out) >= limit:
                    return out
    return out


def find_compiler():
    for cand in ("clang++", "g++"):
        path = shutil.which(cand)
        if path:
            return path
    return None


def compiler_version(compiler):
    try:
        out = subprocess.run([compiler, "--version"], capture_output=True,
                             text=True, timeout=10)
        return (out.stdout or out.stderr).splitlines()[0][:200]
    except (OSError, subprocess.TimeoutExpired, IndexError):
        return ""


def sanitizer_compile(root, compiler=None, timeout=COMPILE_TIMEOUT):
    """-fsyntax-only with ASan/UBSan flags per TU. Never links/runs them.
    Returns (status, reason, findings, details)."""
    sources = find_cpp_sources(root)
    if not sources:
        return ("skipped", "no C/C++ sources", [],
                {"files_checked": 0})
    compiler = compiler or find_compiler()
    if not compiler:
        return ("skipped", "no clang++/g++ on runner", [],
                {"files_checked": 0})
    root = Path(root)
    findings, failures = [], 0
    for src in sources:
        rel = str(src.relative_to(root)).replace(os.sep, "/")
        # gv/sdk.hpp is platform-provided (audit/include), not in the
        # developer archive; without -I every SDK game fails to compile.
        inc = Path(__file__).resolve().parent.parent / "include"
        cmd = [compiler, "-std=c++20", "-fsyntax-only",
               *([f"-I{inc}"] if inc.is_dir() else []),
               "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
               "-Wall", "-Wextra", str(src)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            failures += 1
            findings.append(finding(
                "GV-RUNTIME-002", "Sanitizer compile timed out", "medium",
                rel, f"Compiler exceeded {timeout}s on this file."))
            continue
        if proc.returncode != 0:
            failures += 1
            # First diagnostic line only, path-stripped; no source text.
            diag = ""
            for line in (proc.stderr or "").splitlines():
                if "error:" in line:
                    diag = line.split("error:", 1)[1].strip()[:200]
                    break
            findings.append(finding(
                "GV-RUNTIME-001",
                "File does not compile under ASan/UBSan syntax check",
                "medium", rel,
                f"Compile-only check failed (may be missing headers/"
                f"defines, not necessarily a bug): {diag}"))
    details = {"files_checked": len(sources), "compile_failures": failures,
               "compiler": compiler_version(compiler),
               "note": "syntax/sanitizer compile only; untrusted binaries "
                       "are never linked or executed"}
    return ("completed",
            f"{len(sources)} file(s) syntax-checked, {failures} failure(s)",
            findings, details)


def run_auditor_harness(compiler=None, timeout=HARNESS_TIMEOUT):
    """Compile+run ONLY the embedded auditor harness under ASan/UBSan with
    deterministic seeds. Returns (status, reason, details)."""
    compiler = compiler or find_compiler()
    if not compiler:
        return ("skipped", "no clang++/g++ on runner", {})
    with tempfile.TemporaryDirectory(prefix="gv-harness-") as d:
        src = Path(d) / "harness.cpp"
        exe = Path(d) / "harness"
        src.write_text(HARNESS_SOURCE, encoding="utf-8")
        build = subprocess.run(
            [compiler, "-std=c++20", "-O1", "-g",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             str(src), "-o", str(exe)],
            capture_output=True, text=True, timeout=timeout)
        if build.returncode != 0:
            return ("failed",
                    "auditor harness failed to build with sanitizers: "
                    + (build.stderr or "")[:300], {})
        for seed in HARNESS_SEEDS:
            run = subprocess.run([str(exe)], input=seed,
                                 capture_output=True, timeout=timeout)
            if run.returncode != 0:
                return ("failed",
                        f"auditor harness exited {run.returncode} on a "
                        f"{len(seed)}-byte seed (sanitizer runtime broken?)",
                        {"seeds": len(HARNESS_SEEDS)})
    return ("completed",
            f"auditor harness ran clean under ASan/UBSan on "
            f"{len(HARNESS_SEEDS)} deterministic seeds",
            {"seeds": len(HARNESS_SEEDS),
             "note": "auditor-owned code only; untrusted code never runs"})


# ------------------------------------------------------------------- wasm
def _read_leb128(data, pos):
    result, shift = 0, 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("LEB128 too long")
    raise ValueError("truncated LEB128")


def inspect_wasm_bytes(data):
    """Static wasm inspection: magic/version, section ids, import names.
    Returns {valid, sections, imports, error}. No execution, ever."""
    info = {"valid": False, "sections": [], "imports": [], "error": ""}
    if len(data) < 8 or data[:4] != b"\x00asm":
        info["error"] = "missing wasm magic (\\0asm)"
        return info
    version = int.from_bytes(data[4:8], "little")
    if version != 1:
        info["error"] = f"unsupported wasm version {version}"
        return info
    pos = 8
    try:
        while pos < len(data):
            section = data[pos]
            pos += 1
            size, pos = _read_leb128(data, pos)
            end = pos + size
            if end > len(data):
                raise ValueError(f"section {section} overruns file")
            info["sections"].append(section)
            if section == 2:  # import section
                count, p = _read_leb128(data, pos)
                for _ in range(count):
                    mod_len, p = _read_leb128(data, p)
                    module = data[p:p + mod_len].decode("utf-8", "replace")
                    p += mod_len
                    name_len, p = _read_leb128(data, p)
                    name = data[p:p + name_len].decode("utf-8", "replace")
                    p += name_len
                    kind = data[p]
                    p += 1
                    info["imports"].append(
                        {"module": module, "name": name, "kind": kind})
                    # Skip the type/index LEB for func/table/mem/global.
                    if kind == 0x00:      # func: type index
                        _, p = _read_leb128(data, p)
                    elif kind == 0x01:    # table: elemtype + limits
                        p += 1
                        flags, p = _read_leb128(data, p)
                        _, p = _read_leb128(data, p)
                        if flags & 1:
                            _, p = _read_leb128(data, p)
                    elif kind == 0x02:    # memory: limits
                        flags, p = _read_leb128(data, p)
                        _, p = _read_leb128(data, p)
                        if flags & 1:
                            _, p = _read_leb128(data, p)
                    elif kind == 0x03:    # global: valtype + mutability
                        p += 2
                    else:
                        raise ValueError(f"unknown import kind {kind}")
            pos = end
    except (ValueError, IndexError) as exc:
        info["error"] = f"malformed wasm: {exc}"
        return info
    info["valid"] = True
    return info


# Import names that suggest host escape hatches a game module should not
# need. Heuristic review flag only, not proof of malice.
SUSPICIOUS_IMPORTS = {"system", "popen", "exec", "eval", "fetch",
                      "XMLHttpRequest", "WebSocket", "open", "socket"}


def wasm_inspect(root):
    root = Path(root)
    wasms = [p for p in sorted(root.rglob("*.wasm"))
             if not p.is_symlink() and not (set(p.parts) & SKIP_DIRS)]
    if not wasms:
        return ("skipped", "no .wasm files in source tree", [],
                {"files_checked": 0})
    findings, details = [], {"files_checked": len(wasms), "files": []}
    for path in wasms[:MAX_FILES]:
        rel = str(path.relative_to(root)).replace(os.sep, "/")
        try:
            info = inspect_wasm_bytes(path.read_bytes()[:16 * 1024 * 1024])
        except OSError as exc:
            info = {"valid": False, "sections": [], "imports": [],
                    "error": str(exc)}
        details["files"].append({"path": rel, "valid": info["valid"],
                                 "imports": info["imports"],
                                 "error": info["error"]})
        if not info["valid"]:
            f = finding("GV-WASM-001", "Invalid/malformed wasm module",
                        "high", rel, info["error"])
            f["tool"] = "wasm-build"
            findings.append(f)
        for imp in info["imports"]:
            if imp["name"] in SUSPICIOUS_IMPORTS:
                f = finding("GV-WASM-002",
                            f"Suspicious wasm import {imp['module']}."
                            f"{imp['name']}", "medium", rel,
                            "Host-capability import needs manual review; "
                            "heuristic only.")
                f["tool"] = "wasm-build"
                findings.append(f)
    return ("completed", f"{len(wasms)} wasm file(s) inspected",
            findings, details)


def _emit(out, status, reason, findings, details):
    payload = {"status": status, "reason": reason, "findings": findings,
               "details": details}
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(payload, indent=2),
                             encoding="utf-8")
    print(f"{status}: {reason} (findings={len(findings)})")
    return {"completed": 0, "skipped": 2, "failed": 1}[status]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("sanitizer", "wasm"):
        p = sub.add_parser(name)
        p.add_argument("--root", required=True)
        p.add_argument("--out", default="")
    args = ap.parse_args(argv)
    if args.cmd == "wasm":
        return _emit(args.out, *wasm_inspect(args.root))
    status, reason, findings, details = sanitizer_compile(args.root)
    h_status, h_reason, h_details = run_auditor_harness()
    details["auditor_harness"] = {"status": h_status, "reason": h_reason,
                                  **h_details}
    if status == "completed" and h_status == "failed":
        status, reason = "failed", h_reason
    elif status == "completed":
        reason = f"{reason}; {h_reason}"
    return _emit(args.out, status, reason, findings, details)


if __name__ == "__main__":
    raise SystemExit(main())
