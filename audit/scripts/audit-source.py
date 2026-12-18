#!/usr/bin/env python3
"""GameVerse separate-repo source auditor. Python 3.10+ stdlib only.

Used by audit/workflows/audit-source.yml, which is uploaded to the separate
mehedi42x/GameVerse-Auditor repo as .github/workflows/audit-source.yml.
This file must stay self-contained: in the auditor repo audit_lib.py /
run-audit.py may not be present, so nothing here imports them. When
run-audit.py IS present the workflow runs it as the custom scanner and this
script only normalizes its report; otherwise the built-in rules below run.

Honesty contract (same as audit_lib.py): a tool that is missing, skipped or
failed is recorded as skipped/failed and makes the verdict INCOMPLETE (or
FAIL when blocking findings exist). Nothing here ever turns a skipped or
failed tool into a pass, and secret values are never copied into findings,
reports or the callback payload.

Subcommands (see docs/AUDITOR_FLOW.md):
  download-extract  https-only download (50 MB cap) + safe zip/tar extract
  scan-builtin      built-in rules over an extracted tree -> findings JSON
  write-yara-rules  emit the fallback YARA ruleset
  record-tool       write tools/<name>.status.json for one workflow step
  report            collect tool outputs -> report.json/.md/.sarif
  export-findings   status + redacted findings for split-job artifacts
  callback          POST report.json, HMAC-signed (skips honestly)
  audit-local       scan-builtin + report for a local directory (no tools)
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import secrets
import time
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree

SCHEMA_VERSION = 1
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024          # 50 MB download cap
MAX_EXTRACTED_BYTES = 200 * 1024 * 1024       # zip-bomb guard (total)
MAX_MEMBER_BYTES = 50 * 1024 * 1024           # per-file extracted cap
MAX_MEMBERS = 10_000
SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_INT = {s: i for i, s in enumerate(SEVERITIES)}
SEV_ALIASES = {
    "error": "high", "warning": "medium", "warn": "medium", "note": "low",
    "style": "low", "information": "info", "inconclusive": "low",
    "performance": "low", "portability": "low", "moderate": "medium",
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "info": "info", "none": "info", "unknown": "medium",
}
# Native executables / installers must never be in a developer source archive
# (mirrors audit/policies/archive-policy.yml).
EXEC_EXTS = {".exe", ".dll", ".so", ".dylib", ".apk", ".aab", ".ipa",
             ".sh", ".bat", ".cmd", ".ps1", ".com", ".msi", ".deb", ".rpm",
             ".elf", ".bin", ".jar", ".dex"}
SKIP_DIRS = {".git", "node_modules", "build", "dist", ".wrangler", "target",
             "__pycache__"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def norm_sev(value) -> str:
    return SEV_ALIASES.get(str(value).strip().lower(), "medium")


# ---------------------------------------------------------------- findings
def make_finding(tool, rule, title, severity, category, path, line=0,
                 description="", remediation="", line_text=""):
    """One normalized finding. `line_text` only feeds the fingerprint hash;
    it is never stored, so callers must still not pass secret values."""
    norm = re.sub(r"\s+", " ", str(line_text).strip())[:200]
    fp = hashlib.sha256(
        f"{tool}|{rule}|{path}|{norm or title}".encode()).hexdigest()[:32]
    return {
        "finding_id": str(uuid.uuid4()), "tool": tool, "rule_id": str(rule),
        "fingerprint": fp, "title": str(title)[:300],
        "description": str(description)[:1000], "category": category,
        "severity": norm_sev(severity), "file_path": str(path),
        "start_line": int(line or 0), "remediation": str(remediation)[:500],
    }


def dedupe_findings(findings):
    by = {}
    for f in findings:
        fp = f["fingerprint"]
        if fp in by:
            if SEV_INT[f["severity"]] > SEV_INT[by[fp]["severity"]]:
                by[fp]["severity"] = f["severity"]
            tools = by[fp].setdefault("also_reported_by", [])
            if f["tool"] != by[fp]["tool"] and f["tool"] not in tools:
                tools.append(f["tool"])
        else:
            by[fp] = dict(f)
    return sorted(by.values(),
                  key=lambda x: (-SEV_INT[x["severity"]], x["file_path"],
                                 x["start_line"], x["rule_id"]))


def severity_counts(findings):
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def verdict_for(findings, tools, extract_status="extracted"):
    """FAIL: blocking (critical/high) finding or rejected/failed archive.
    INCOMPLETE: no blocking finding, but a required tool/build did not
    complete. Optional tools (CodeQL when disabled, wasm-build when there
    is no wasm target) are recorded but do not block PASS.
    PASS: every required tool completed and no critical/high finding.
    PASS is never returned when anything was skipped or failed."""
    if extract_status in ("rejected", "failed"):
        return "FAIL"
    if any(SEV_INT[f["severity"]] >= SEV_INT["high"] for f in findings):
        return "FAIL"
    # Not-applicable skips (scene-only game: nothing for that tool to
    # check) do not block PASS; install/run failures still do.
    na = ("no c/c++ sources", "no cmakelists", "no dependency manifests",
          "no .wasm files")
    if any(t.get("status") != "completed" and t.get("required", True)
           and not (t.get("status") == "skipped" and any(
               s in str(t.get("reason", "")).lower() for s in na))
           for t in tools):
        return "INCOMPLETE"
    return "PASS"


def relativize(path, root):
    """Tool output paths -> path relative to extracted root when possible."""
    p = str(path or "")
    if root:
        root_s = str(Path(root).resolve())
        try:
            p = str(Path(p).resolve().relative_to(root_s))
        except (ValueError, OSError):
            if p.startswith(root_s + os.sep):
                p = p[len(root_s) + 1:]
    return p.replace(os.sep, "/")


# --------------------------------------------------------------------- URLs
def redact_url(url):
    """Scheme+host+path only. Signed download/callback URLs carry secrets in
    the query string; those must never reach logs, reports or artifacts."""
    try:
        u = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return ""
    if not u.scheme or not u.netloc:
        return ""
    return urllib.parse.urlunsplit((u.scheme, u.hostname or "", u.path, "", ""))


def validate_https_url(url, label="url"):
    u = urllib.parse.urlsplit(str(url or "").strip())
    if u.scheme != "https":
        raise ValueError(f"{label} must use https (got scheme {u.scheme!r})")
    if not u.hostname:
        raise ValueError(f"{label} has no host")
    if u.username or u.password:
        raise ValueError(f"{label} must not embed credentials")
    return str(url).strip()


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_https_url(newurl, "redirect target")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_archive(url, dest, max_bytes=MAX_ARCHIVE_BYTES, timeout=120,
                     opener=None):
    """Stream an https archive to dest enforcing the size cap while reading
    (Content-Length alone is not trusted). Returns {bytes, sha256, host}."""
    validate_https_url(url, "source_url")
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(
        url, headers={"User-Agent": "GameVerse-Auditor/1.0"})
    open_fn = opener.open if opener is not None else \
        urllib.request.build_opener(_HttpsOnlyRedirect).open
    total, digest = 0, hashlib.sha256()
    with open_fn(req, timeout=timeout) as resp, open(dest, "wb") as fh:
        declared = resp.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise ValueError(
                f"archive declares {declared} bytes, cap is {max_bytes}")
        while True:
            chunk = resp.read(1024 * 256)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                fh.close()
                dest.unlink(missing_ok=True)
                raise ValueError(
                    f"archive exceeds {max_bytes} byte cap while downloading")
            digest.update(chunk)
            fh.write(chunk)
    if total == 0:
        dest.unlink(missing_ok=True)
        raise ValueError("downloaded archive is empty")
    return {"bytes": total, "sha256": digest.hexdigest(),
            "host": urllib.parse.urlsplit(url).hostname}


# ------------------------------------------------------------ safe extract
def _member_problem(name, size, is_link, is_special, mode):
    """Reason string if an archive member must be rejected, else None."""
    if not name or name.endswith("/"):
        return None  # directory entry; still path-checked by caller below
    if "\\" in name:
        return "backslash in path (possible Windows traversal)"
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return "absolute path"
    if ".." in Path(name).parts:
        return "path traversal (..)"
    if is_link:
        return "symlink/hardlink member"
    if is_special:
        return "special file (device/fifo/socket)"
    if Path(name).suffix.lower() in EXEC_EXTS:
        return f"executable file type {Path(name).suffix.lower()}"
    if mode is not None and mode & 0o111:
        return "executable permission bit set"
    if mode is not None and mode & 0o7000:
        return "setuid/setgid/sticky bit set"
    if size > MAX_MEMBER_BYTES:
        return f"member larger than {MAX_MEMBER_BYTES} bytes"
    return None


def _check_dir_name(name):
    if "\\" in name or name.startswith("/") or \
            re.match(r"^[A-Za-z]:", name) or ".." in Path(name).parts:
        return "unsafe directory path"
    return None


def safe_extract(archive, dest):
    """Validate EVERY member first; if anything is rejected, extract
    NOTHING and report all rejections. Returns a meta dict:
    {status: extracted|rejected|failed, format, files, total_bytes,
     rejected: [{path, reason}], error}"""
    archive, dest = Path(archive), Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    meta = {"status": "failed", "format": "", "files": 0, "total_bytes": 0,
            "rejected": [], "error": ""}
    members = []  # (name, size, reader-callable) for regular files
    try:
        if zipfile.is_zipfile(archive):
            meta["format"] = "zip"
            with zipfile.ZipFile(archive) as zf:
                infos = zf.infolist()
                if len(infos) > MAX_MEMBERS:
                    meta["rejected"].append(
                        {"path": archive.name,
                         "reason": f"more than {MAX_MEMBERS} members"})
                seen = set()
                for info in infos:
                    mode = (info.external_attr >> 16) & 0xFFFF
                    is_dir = info.is_dir()
                    problem = _check_dir_name(info.filename) if is_dir else \
                        _member_problem(
                            info.filename, info.file_size,
                            stat.S_ISLNK(mode) if mode else False,
                            # file-type bits 0 = writer stored permissions
                            # only (common); that is a regular file, not a
                            # special file.
                            bool(mode & 0o170000) and not (
                                stat.S_ISREG(mode) or stat.S_ISDIR(mode)
                                or stat.S_ISLNK(mode)),
                            stat.S_IMODE(mode) if mode else None)
                    if info.flag_bits & 0x1:
                        problem = "encrypted member"
                    if not is_dir and info.filename in seen:
                        problem = "duplicate member path"
                    seen.add(info.filename)
                    if problem:
                        meta["rejected"].append(
                            {"path": info.filename, "reason": problem})
                    elif not is_dir:
                        members.append((info.filename, info.file_size,
                                        ("zip", info.filename)))
                total = sum(m[1] for m in members)
                if total > MAX_EXTRACTED_BYTES:
                    meta["rejected"].append(
                        {"path": archive.name,
                         "reason": f"extracted size {total} exceeds "
                                   f"{MAX_EXTRACTED_BYTES} byte cap"})
                if meta["rejected"]:
                    meta["status"] = "rejected"
                    return meta
                for name, _size, _ref in members:
                    target = (dest / name).resolve()
                    if dest.resolve() not in target.parents:
                        raise ValueError(f"member escapes destination: {name}")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(name) as src, open(target, "wb") as fh:
                        shutil.copyfileobj(src, fh, 1024 * 256)
                    os.chmod(target, 0o644)
        elif tarfile.is_tarfile(archive):
            meta["format"] = "tar"
            with tarfile.open(archive, "r:*") as tf:
                entries = tf.getmembers()
                if len(entries) > MAX_MEMBERS:
                    meta["rejected"].append(
                        {"path": archive.name,
                         "reason": f"more than {MAX_MEMBERS} members"})
                seen = set()
                for entry in entries:
                    if entry.isdir():
                        problem = _check_dir_name(entry.name)
                    elif entry.isfile():
                        problem = _member_problem(
                            entry.name, entry.size, False, False,
                            stat.S_IMODE(entry.mode))
                        if entry.name in seen:
                            problem = "duplicate member path"
                        seen.add(entry.name)
                    else:  # symlink, hardlink, device, fifo, pax-global...
                        problem = _member_problem(
                            entry.name, entry.size,
                            entry.issym() or entry.islnk(),
                            not (entry.issym() or entry.islnk()),
                            None) or "non-regular member"
                    if problem:
                        meta["rejected"].append(
                            {"path": entry.name, "reason": problem})
                    elif entry.isfile():
                        members.append((entry.name, entry.size,
                                        ("tar", entry.name)))
                total = sum(m[1] for m in members)
                if total > MAX_EXTRACTED_BYTES:
                    meta["rejected"].append(
                        {"path": archive.name,
                         "reason": f"extracted size {total} exceeds "
                                   f"{MAX_EXTRACTED_BYTES} byte cap"})
                if meta["rejected"]:
                    meta["status"] = "rejected"
                    return meta
                for name, _size, _ref in members:
                    target = (dest / name).resolve()
                    if dest.resolve() not in target.parents:
                        raise ValueError(f"member escapes destination: {name}")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    src = tf.extractfile(name)
                    if src is None:
                        raise ValueError(f"cannot read member: {name}")
                    with src, open(target, "wb") as fh:
                        shutil.copyfileobj(src, fh, 1024 * 256)
                    os.chmod(target, 0o644)
        else:
            meta["error"] = "unsupported archive format (expected zip or tar)"
            return meta
    except (zipfile.BadZipFile, tarfile.TarError, OSError, ValueError) as exc:
        meta["status"] = "failed"
        meta["error"] = str(exc)[:300]
        return meta
    meta.update(status="extracted", files=len(members),
                total_bytes=sum(m[1] for m in members))
    return meta


def normalize_expected_sha256(value):
    """'' -> '' (not provided); 64 hex chars -> lowercase; else ValueError."""
    v = str(value or "").strip().lower()
    if not v:
        return ""
    if not re.fullmatch(r"[0-9a-f]{64}", v):
        raise ValueError("source_sha256 must be 64 hex characters")
    return v


def download_and_extract(url, archive_path, dest, expected_sha256="",
                         opener=None):
    """Never raises for expected failures; meta always describes outcome.
    When expected_sha256 is given, the downloaded archive's SHA-256 must
    match it exactly or NOTHING is extracted (status failed) — this binds
    the audit to the exact object the backend dispatched."""
    meta = {"status": "failed", "format": "", "files": 0, "total_bytes": 0,
            "rejected": [], "error": "", "source": redact_url(url),
            "archive_bytes": 0, "archive_sha256": "",
            "expected_sha256": "", "sha256_verified": False}
    try:
        meta["expected_sha256"] = normalize_expected_sha256(expected_sha256)
    except ValueError as exc:
        meta["error"] = str(exc)
        Path(dest).mkdir(parents=True, exist_ok=True)
        return meta
    try:
        got = download_archive(url, archive_path, opener=opener)
        meta["archive_bytes"] = got["bytes"]
        meta["archive_sha256"] = got["sha256"]
    except Exception as exc:  # network, https, size cap: report, don't hide
        meta["error"] = f"download failed: {exc}"[:300]
        Path(dest).mkdir(parents=True, exist_ok=True)
        return meta
    if meta["expected_sha256"]:
        if not hmac.compare_digest(meta["expected_sha256"],
                                   meta["archive_sha256"]):
            meta["error"] = ("source_sha256 mismatch: downloaded archive "
                             f"sha256 {meta['archive_sha256']} != expected "
                             f"{meta['expected_sha256']}; nothing extracted")
            Path(dest).mkdir(parents=True, exist_ok=True)
            return meta
        meta["sha256_verified"] = True
    extracted = safe_extract(archive_path, dest)
    meta.update(extracted)
    meta["source"] = redact_url(url)
    return meta


# ---------------------------------------------------------- built-in rules
# Mirrors the rule intent of audit_lib.py but self-contained (see header).
SECRET_RULES = [
    ("GV-SECRET-001", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "critical", "Private key material"),
    ("GV-SECRET-002", re.compile(
        r"\bghp_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
     "critical", "GitHub token pattern"),
    ("GV-SECRET-003", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "critical", "AWS access key pattern"),
    ("GV-SECRET-004", re.compile(
        r"(?i)\b(?:api[_-]?key|client[_-]?secret|password|passwd)"
        r"\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']"),
     "high", "Hardcoded credential assignment"),
    ("GV-SECRET-005", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
     "critical", "API secret key pattern"),
]
CPP_RULES = [
    ("GV-CPP-001", re.compile(r"\b(strcpy|strcat|gets|sprintf|vsprintf)\s*\("),
     "high", "memory_safety", "Unsafe unbounded C string function",
     "Use std::string / std::format / bounded alternatives."),
    ("GV-CPP-002", re.compile(r"\b(system|popen)\s*\("),
     "high", "security", "Shell command execution",
     "Avoid shell; use direct APIs with validated args."),
    ("GV-CPP-003", re.compile(r"\b(malloc|calloc|realloc|alloca)\s*\("),
     "medium", "memory_safety", "Manual allocation",
     "Prefer RAII containers / smart pointers."),
    ("GV-CPP-004", re.compile(r"\breinterpret_cast\s*<"),
     "low", "correctness", "reinterpret_cast (review aliasing/alignment)",
     "Justify or use std::bit_cast / memcpy with bounds."),
    ("GV-CPP-005", re.compile(r"\bconst_cast\s*<"),
     "low", "correctness", "const_cast (review const correctness)",
     "Remove const_cast where possible."),
    ("GV-CPP-006", re.compile(r"\bmemcpy\s*\("),
     "info", "memory_safety", "memcpy call (verify bounds)",
     "Verify destination capacity and length source."),
]
CMAKE_RULES = [
    ("GV-CMAKE-001", re.compile(r"execute_process\s*\("),
     "medium", "build", "execute_process in CMake",
     "Review command and inputs."),
    ("GV-CMAKE-002", re.compile(r"file\s*\(\s*DOWNLOAD"),
     "high", "build", "Download at configure time without hash check",
     "Pin URL + EXPECTED_HASH."),
    ("GV-CMAKE-003", re.compile(r"(?<![\w-])-w\b|/W0\b|Wno-error"),
     "medium", "build", "Compiler warnings suppressed",
     "Do not silence warnings globally."),
]
GENERIC_RULES = [
    ("GV-GEN-001", re.compile(r"\b(curl|wget)\b[^\n]*\|\s*(ba)?sh\b"),
     "high", "security", "Download piped to shell",
     "Download, verify checksum, then run."),
    ("GV-GEN-002", re.compile(r"pull_request_target"),
     "high", "security", "pull_request_target workflow trigger",
     "Never run untrusted code with secrets under pull_request_target."),
    ("GV-GEN-003", re.compile(r"permissions:\s*write-all"),
     "high", "security", "write-all workflow permissions",
     "Use least-privilege permissions."),
]
CPP_EXTS = {".cpp", ".cc", ".cxx", ".c", ".hpp", ".hh", ".hxx", ".h"}
BINARY_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".wasm",
               ".apk", ".gz", ".zip", ".tar", ".glb", ".gltf", ".mp3",
               ".ogg", ".wav", ".ttf", ".otf", ".pdf"}


def scan_builtin(root):
    """Built-in custom scanner used when run-audit.py is not present.
    Text-only; never executes anything from the tree. Secret values are
    never stored (fingerprint uses rule+path only)."""
    root = Path(root)
    findings = []
    if not root.is_dir():
        return [make_finding("gv-builtin", "GV-GEN-000",
                             "Source tree missing", "critical", "build", ".",
                             description=f"{root} is not a directory")]
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS
                   and not os.path.islink(os.path.join(dirpath, d))]
        for name in sorted(files):
            path = Path(dirpath) / name
            rel = str(path.relative_to(root)).replace(os.sep, "/")
            if path.is_symlink():
                findings.append(make_finding(
                    "gv-builtin", "GV-ARC-003", "Symlink in source tree",
                    "high", "security", rel,
                    description="Symlinks are rejected in developer source.",
                    line_text=rel))
                continue
            if path.suffix.lower() in EXEC_EXTS:
                findings.append(make_finding(
                    "gv-builtin", "GV-ARC-002",
                    f"Executable file in source tree: {name}", "high",
                    "security", rel,
                    description="Developer packages must not contain "
                                "native executables.", line_text=rel))
                continue
            if path.suffix.lower() in BINARY_EXTS:
                continue
            try:
                if path.stat().st_size > 2_000_000:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "\x00" in text[:4096]:
                continue
            is_cmake = name == "CMakeLists.txt" or \
                path.suffix.lower() == ".cmake"
            for lineno, line in enumerate(text.splitlines(), 1):
                if "EXAMPLE" not in line and "placeholder" not in line.lower():
                    for rid, rx, sev, title in SECRET_RULES:
                        if rx.search(line):
                            findings.append(make_finding(
                                "gv-builtin", rid, title, sev,
                                "secret_exposure", rel, lineno,
                                description="Secret-like value detected; "
                                            "value is never stored or printed.",
                                remediation="Rotate the credential, move to "
                                            "a secret store, purge history.",
                                line_text=rid + rel))
                rules = []
                if path.suffix.lower() in CPP_EXTS:
                    rules += CPP_RULES
                if is_cmake:
                    rules += CMAKE_RULES
                rules += GENERIC_RULES
                code = line.split("//")[0] \
                    if path.suffix.lower() in CPP_EXTS else line
                for rid, rx, sev, cat, title, remed in rules:
                    if rx.search(code):
                        findings.append(make_finding(
                            "gv-builtin", rid, title, sev, cat, rel, lineno,
                            description=f"{title} at {rel}:{lineno} "
                                        "(source text redacted)",
                            remediation=remed, line_text=line))
    return dedupe_findings(findings)


YARA_RULES = """\
// GameVerse fallback YARA rules (audit-source.py). Heuristics only: a match
// is NOT proof of malice. Prefer audit/yara/rules/gameverse.yar when present.
rule GV_Suspicious_Shell_Download
{
    meta:
        description = "curl/wget piped to shell in a text artifact"
        severity = "high"
    strings:
        $a = /curl[^\\n]*\\|\\s*(ba)?sh/
        $b = /wget[^\\n]*\\|\\s*(ba)?sh/
    condition:
        any of them
}
rule GV_Private_Key_Material
{
    meta:
        description = "PEM private key header"
        severity = "critical"
    strings:
        $a = "-----BEGIN"
        $b = "PRIVATE KEY-----"
    condition:
        all of them
}
rule GV_Reverse_Shell_Hint
{
    meta:
        description = "reverse-shell style command fragment"
        severity = "high"
    strings:
        $a = "/dev/tcp/"
        $b = "bash -i >&"
        $c = "nc -e /bin"
    condition:
        any of them
}
"""


def write_yara_rules(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(YARA_RULES, encoding="utf-8")
    return str(path)


# ------------------------------------------------------------- tool parsers
# Each parser takes raw tool output text and returns normalized findings.
# Parsers never copy secret values (gitleaks/trivy secret fields) through.
def parse_cppcheck_xml(text, root=""):
    findings = []
    tree = ElementTree.fromstring(text)
    for err in tree.iter("error"):
        loc = err.find("location")
        path = relativize(loc.get("file", "") if loc is not None else "", root)
        line = int(loc.get("line", 0)) if loc is not None and \
            str(loc.get("line", "")).isdigit() else 0
        findings.append(make_finding(
            "cppcheck", err.get("id", "cppcheck"),
            err.get("msg", "cppcheck finding"), err.get("severity", "medium"),
            "correctness", path, line,
            description=err.get("verbose", "")[:500],
            line_text=err.get("msg", "")))
    return findings


_CLANG_TIDY_RE = re.compile(
    r"^(.+?):(\d+):(\d+):\s+(error|warning|note):\s+(.+?)\s*\[([\w.-]+)\]\s*$")


def parse_clang_tidy(text, root=""):
    findings = []
    for line in text.splitlines():
        m = _CLANG_TIDY_RE.match(line.strip())
        if not m:
            continue
        path, lineno, _col, level, msg, check = m.groups()
        if level == "note":
            continue
        findings.append(make_finding(
            "clang-tidy", check, msg, "high" if level == "error" else "medium",
            "security" if check.startswith(("bugprone", "clang-analyzer"))
            else "correctness",
            relativize(path, root), int(lineno), line_text=msg))
    return findings


def parse_gitleaks_json(text, root=""):
    data = json.loads(text) if text.strip() else []
    findings = []
    for item in data if isinstance(data, list) else []:
        # item["Secret"] / item["Match"] deliberately never read into output.
        findings.append(make_finding(
            "gitleaks", item.get("RuleID", "gitleaks"),
            f"Secret detected ({item.get('Description', 'gitleaks rule')})",
            "critical", "secret_exposure",
            relativize(item.get("File", ""), root),
            item.get("StartLine", 0),
            description="Secret value redacted; rotate the credential.",
            remediation="Rotate, move to a secret store, purge history.",
            line_text=str(item.get("RuleID", "")) + str(item.get("File", ""))))
    return findings


def parse_osv_json(text, root=""):
    data = json.loads(text) if text.strip() else {}
    findings = []
    for result in data.get("results", []) or []:
        source = relativize((result.get("source") or {}).get("path", ""), root)
        for pkg in result.get("packages", []) or []:
            info = pkg.get("package") or {}
            for vuln in pkg.get("vulnerabilities", []) or []:
                sev = "high"
                for s in vuln.get("severity", []) or []:
                    if str(s.get("type", "")).upper().startswith("CVSS"):
                        sev = "high"
                db_sev = ((vuln.get("database_specific") or {})
                          .get("severity") or "")
                if db_sev:
                    sev = norm_sev(db_sev)
                findings.append(make_finding(
                    "osv-scanner", vuln.get("id", "osv"),
                    f"{info.get('name', 'package')} "
                    f"{info.get('version', '')}: "
                    f"{vuln.get('summary', 'known vulnerability')}",
                    sev, "dependency", source,
                    description=(vuln.get("details") or "")[:500],
                    remediation="Upgrade to a fixed version.",
                    line_text=str(vuln.get("id", "")) + str(info.get("name", ""))))
    return findings


def parse_trivy_json(text, root=""):
    data = json.loads(text) if text.strip() else {}
    findings = []
    for result in data.get("Results", []) or []:
        target = relativize(result.get("Target", ""), root)
        for vuln in result.get("Vulnerabilities", []) or []:
            findings.append(make_finding(
                "trivy", vuln.get("VulnerabilityID", "trivy"),
                f"{vuln.get('PkgName', 'package')} "
                f"{vuln.get('InstalledVersion', '')}: "
                f"{vuln.get('Title', 'vulnerability')}",
                vuln.get("Severity", "medium"), "dependency", target,
                description=(vuln.get("Description") or "")[:500],
                remediation=f"Upgrade to {vuln.get('FixedVersion', 'fixed version')}.",
                line_text=str(vuln.get("VulnerabilityID", ""))
                + str(vuln.get("PkgName", ""))))
        for secret in result.get("Secrets", []) or []:
            # secret["Match"] deliberately never read into output.
            findings.append(make_finding(
                "trivy", secret.get("RuleID", "trivy-secret"),
                f"Secret detected ({secret.get('Title', 'trivy rule')})",
                secret.get("Severity", "critical"), "secret_exposure", target,
                secret.get("StartLine", 0),
                description="Secret value redacted; rotate the credential.",
                line_text=str(secret.get("RuleID", "")) + target))
        for mis in result.get("Misconfigurations", []) or []:
            findings.append(make_finding(
                "trivy", mis.get("ID", "trivy-misconfig"),
                mis.get("Title", "misconfiguration"),
                mis.get("Severity", "medium"), "security", target,
                (mis.get("CauseMetadata") or {}).get("StartLine", 0),
                description=(mis.get("Description") or "")[:500],
                remediation=mis.get("Resolution", ""),
                line_text=str(mis.get("ID", "")) + target))
    return findings


def parse_clamav(text, root=""):
    findings = []
    for line in text.splitlines():
        m = re.match(r"^(.+?):\s+(.+?)\s+FOUND\s*$", line.strip())
        if m:
            findings.append(make_finding(
                "clamav", "clamav-found", f"Malware signature: {m.group(2)}",
                "critical", "malware", relativize(m.group(1), root),
                description="ClamAV signature match; quarantine and review. "
                            "A signature match is strong evidence, verify "
                            "before accusing the developer.",
                line_text=m.group(2)))
    return findings


def parse_yara(text, root=""):
    findings = []
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and not line.startswith(("error", "warning")):
            rule, path = parts
            findings.append(make_finding(
                "yara", rule, f"YARA rule matched: {rule}", "high", "malware",
                relativize(path, root),
                description="Heuristic YARA match; NOT proof of malice. "
                            "Review the file manually.",
                line_text=rule))
    return findings


def parse_custom_json(text, root=""):
    """Accepts run-audit.py report.json ({findings:[...]}) or a bare list
    from scan-builtin. Normalizes field names; drops unknown fields so a
    secret-bearing field can never leak through."""
    data = json.loads(text) if text.strip() else []
    raw = data.get("findings", []) if isinstance(data, dict) else data
    findings = []
    for f in raw if isinstance(raw, list) else []:
        if not isinstance(f, dict):
            continue
        findings.append(make_finding(
            f.get("tool") or f.get("analyzer_name") or "custom",
            f.get("rule_id") or f.get("analyzer_rule_id") or "custom",
            f.get("title", "custom finding"), f.get("severity", "medium"),
            f.get("category", "security"),
            relativize(f.get("file_path", ""), root),
            f.get("start_line", 0),
            description=str(f.get("description", ""))[:500],
            remediation=str(f.get("remediation", ""))[:300],
            line_text=str(f.get("fingerprint", "")) or str(f.get("title", ""))))
    return findings


def parse_sarif_json(text, root=""):
    """CodeQL (or any SARIF 2.1.0) results -> findings. Level error=high."""
    data = json.loads(text) if text.strip() else {}
    findings = []
    for run in data.get("runs", []) or []:
        rules = {}
        driver = ((run.get("tool") or {}).get("driver") or {})
        for rule in driver.get("rules", []) or []:
            rules[rule.get("id", "")] = rule
        for res in run.get("results", []) or []:
            rid = res.get("ruleId", "codeql")
            rule = rules.get(rid, {})
            sev = {"error": "high", "warning": "medium"}.get(
                res.get("level", "warning"), "low")
            # CodeQL security-severity (CVSS-like) upgrades when present.
            try:
                score = float((rule.get("properties") or {}).get(
                    "security-severity", 0))
                if score >= 9:
                    sev = "critical"
                elif score >= 7:
                    sev = "high"
            except (TypeError, ValueError):
                pass
            loc = ((res.get("locations") or [{}])[0]
                   .get("physicalLocation") or {})
            findings.append(make_finding(
                "codeql", rid,
                ((rule.get("shortDescription") or {}).get("text")
                 or ((res.get("message") or {}).get("text", "CodeQL finding"))),
                sev, "security",
                relativize((loc.get("artifactLocation") or {}).get("uri", ""),
                           root),
                (loc.get("region") or {}).get("startLine", 0),
                description=((res.get("message") or {}).get("text", ""))[:500],
                line_text=rid + str((loc.get("artifactLocation") or {})
                                    .get("uri", ""))))
    return findings


# tool name -> (raw output filename in tools dir, parser)
TOOL_OUTPUTS = {
    "custom": ("custom.json", parse_custom_json),
    "cppcheck": ("cppcheck.xml", parse_cppcheck_xml),
    "clang-tidy": ("clang-tidy.txt", parse_clang_tidy),
    "gitleaks": ("gitleaks.json", parse_gitleaks_json),
    "osv-scanner": ("osv-scanner.json", parse_osv_json),
    "trivy": ("trivy.json", parse_trivy_json),
    "clamav": ("clamav.txt", parse_clamav),
    "yara": ("yara.txt", parse_yara),
    "build": (None, None),
    "sbom-license": ("sbom-license.json", parse_custom_json),
    "sanitizer": ("sanitizer.json", parse_custom_json),
    "wasm-build": ("wasm-build.json", parse_custom_json),
    "codeql": ("codeql.sarif", parse_sarif_json),
}
# Recorded when present/enabled; a missing or skipped optional tool is
# shown in the report but never turns PASS into INCOMPLETE (and a
# completed optional tool's findings still count, incl. blocking ones).
OPTIONAL_TOOLS = {"codeql", "wasm-build"}
EXPECTED_TOOLS = list(TOOL_OUTPUTS)


def record_tool(tools_dir, name, status, exit_code=None, reason="",
                version="", required=None):
    if status not in ("completed", "skipped", "failed"):
        raise ValueError(f"bad tool status {status!r}")
    tools_dir = Path(tools_dir)
    tools_dir.mkdir(parents=True, exist_ok=True)
    if required is None:
        required = name not in OPTIONAL_TOOLS
    record = {"name": name, "status": status, "exit_code": exit_code,
              "reason": str(reason)[:500], "version": str(version)[:200],
              "required": bool(required), "recorded_at": now_iso()}
    (tools_dir / f"{name}.status.json").write_text(
        json.dumps(record, indent=2), encoding="utf-8")
    return record


def collect_tools(tools_dir, root=""):
    """Read <tool>.status.json + raw outputs. A tool with no status file is
    recorded skipped ('no status recorded'), never assumed to have passed.
    Unparseable output downgrades a completed tool to failed."""
    tools_dir = Path(tools_dir)
    tools, findings = [], []
    for name in EXPECTED_TOOLS:
        status_path = tools_dir / f"{name}.status.json"
        if status_path.exists():
            try:
                record = json.loads(status_path.read_text(encoding="utf-8"))
            except (ValueError, OSError) as exc:
                record = {"name": name, "status": "failed", "exit_code": None,
                          "reason": f"unreadable status file: {exc}",
                          "version": ""}
        else:
            record = {"name": name, "status": "skipped", "exit_code": None,
                      "reason": ("optional tool not enabled / no status "
                                 "recorded" if name in OPTIONAL_TOOLS else
                                 "no status recorded (step did not run)"),
                      "version": ""}
        record.setdefault("name", name)
        record.setdefault("required", name not in OPTIONAL_TOOLS)
        if record.get("status") not in ("completed", "skipped", "failed"):
            record["status"] = "failed"
            record["reason"] = "invalid status in status file"
        raw_name, parser = TOOL_OUTPUTS[name]
        got = []
        # Split-job artifacts carry <tool>.findings.json (already parsed and
        # secret-redacted) instead of raw output; prefer raw when present.
        exported = tools_dir / f"{name}.findings.json"
        if parser and exported.exists() and not (
                raw_name and (tools_dir / raw_name).exists()):
            raw_name, parser = exported.name, parse_custom_json
        if parser and raw_name and (tools_dir / raw_name).exists():
            try:
                got = parser((tools_dir / raw_name).read_text(
                    encoding="utf-8", errors="ignore"), root)
            except Exception as exc:
                if record["status"] == "completed":
                    record["status"] = "failed"
                record["reason"] = (str(record.get("reason", "")) +
                                    f" output parse failed: {exc}").strip()[:500]
                got = []
        elif parser and record["status"] == "completed":
            record["status"] = "failed"
            record["reason"] = "tool reported completed but produced no output file"
        record["finding_count"] = len(got)
        findings.extend(got)
        tools.append(record)
    return tools, findings


def export_findings(tools_dir, out_dir, root=""):
    """Write the split-job artifact payload: per-tool status + parsed,
    secret-redacted findings + apt version records + SBOM. Raw tool output
    (gitleaks/trivy JSON can contain secret values) is NEVER exported."""
    tools_dir, out_dir = Path(tools_dir), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    exported = []
    for name in EXPECTED_TOOLS:
        status = tools_dir / f"{name}.status.json"
        if not status.exists():
            continue
        shutil.copyfile(status, out_dir / status.name)
        exported.append(status.name)
        raw_name, parser = TOOL_OUTPUTS[name]
        if parser and raw_name and (tools_dir / raw_name).exists():
            try:
                got = parser((tools_dir / raw_name).read_text(
                    encoding="utf-8", errors="ignore"), root)
            except Exception:
                got = []  # gate downgrades completed-without-output itself;
                # keep status, write no findings file so it is visible.
                continue
            (out_dir / f"{name}.findings.json").write_text(
                json.dumps(got, indent=2), encoding="utf-8")
            exported.append(f"{name}.findings.json")
    for extra in sorted(tools_dir.glob("apt-versions*.txt")) + \
            sorted(tools_dir.glob("*.cdx.json")):
        shutil.copyfile(extra, out_dir / extra.name)
        exported.append(extra.name)
    return exported


# ------------------------------------------------------------------ reports
def build_report(job_id, source_url, extract_meta, tools, findings,
                 submission_id="", source_object_key="", policy_version=""):
    # submission_id/audit_job_id(=job_id)/source_object_key/policy_version
    # are backend dispatch identifiers, echoed verbatim (length-capped)
    # into report + callback so the backend can bind the result to the
    # exact submission/object/policy it dispatched. Legacy callers that
    # only pass job_id/source_url get empty strings for the new fields.
    extract_meta = extract_meta or {"status": "failed",
                                    "error": "no extraction metadata"}
    rejected = extract_meta.get("rejected") or []
    for item in rejected:
        findings.append(make_finding(
            "gv-archive", "GV-ARC-001",
            f"Archive member rejected: {item.get('path', '')}",
            "critical", "security", str(item.get("path", "archive")),
            description=f"Rejected before extraction: {item.get('reason', '')}. "
                        "Nothing from this archive was extracted.",
            remediation="Remove traversal/symlink/executable members and "
                        "re-upload source only.",
            line_text=str(item.get("path", "")) + str(item.get("reason", ""))))
    if extract_meta.get("status") == "failed":
        findings.append(make_finding(
            "gv-archive", "GV-ARC-000", "Source archive could not be audited",
            "critical", "build", "archive",
            description=str(extract_meta.get("error", "unknown error"))[:500],
            line_text=str(extract_meta.get("error", ""))))
    findings = dedupe_findings(findings)
    counts = severity_counts(findings)
    verdict = verdict_for(findings, tools, extract_meta.get("status", "failed"))
    return {
        "schema_version": SCHEMA_VERSION,
        "job_id": str(job_id or "")[:200],
        "audit_job_id": str(job_id or "")[:200],
        "submission_id": str(submission_id or "")[:200],
        "source_object_key": str(source_object_key or "")[:500],
        "policy_version": str(policy_version or "")[:100],
        "generated_at": now_iso(),
        "source": redact_url(source_url),
        "archive": {
            "status": extract_meta.get("status", "failed"),
            "format": extract_meta.get("format", ""),
            "files": extract_meta.get("files", 0),
            "extracted_bytes": extract_meta.get("total_bytes", 0),
            "archive_bytes": extract_meta.get("archive_bytes", 0),
            "archive_sha256": extract_meta.get("archive_sha256", ""),
            "expected_sha256": extract_meta.get("expected_sha256", ""),
            "sha256_verified": bool(extract_meta.get("sha256_verified")),
            "rejected": rejected,
            "error": extract_meta.get("error", ""),
        },
        "verdict": verdict,
        "severity_counts": counts,
        "finding_count": len(findings),
        "tools": tools,
        "findings": findings,
        "limitations": [
            "Skipped/failed tools make the verdict INCOMPLETE, never PASS.",
            "YARA/custom-rule matches are heuristics, not proof of malice.",
            "Built binaries are never executed; no ctest/test run.",
            "Secret values are redacted and never appear in this report.",
        ],
    }


def to_markdown(report):
    counts = report["severity_counts"]
    lines = [
        "# GameVerse Source Audit Report", "",
        f"- Job: `{report['job_id']}`  Generated: {report['generated_at']}",
        f"- Submission: `{report.get('submission_id', '')}`  "
        f"Object: `{report.get('source_object_key', '')}`  "
        f"Policy: `{report.get('policy_version', '')}`  "
        f"SHA256 verified: {report['archive'].get('sha256_verified', False)}",
        f"- Source: {report['source'] or '(redacted)'}",
        f"- Archive: {report['archive']['status']} "
        f"({report['archive']['format'] or 'unknown'}, "
        f"{report['archive']['files']} files, "
        f"sha256 `{report['archive']['archive_sha256'][:16]}…`)",
        f"- Verdict: **{report['verdict']}**",
        f"- Findings: {report['finding_count']} " +
        " ".join(f"{s}={counts[s]}" for s in reversed(SEVERITIES)), "",
        "## Tools", "",
        "| Tool | Status | Exit | Findings | Reason / version |",
        "|---|---|---|---|---|",
    ]
    for t in report["tools"]:
        detail = (t.get("reason") or t.get("version") or "").replace("|", "/")
        lines.append(f"| {t['name']} | {t['status']} | "
                     f"{t.get('exit_code')} | {t.get('finding_count', 0)} | "
                     f"{detail} |")
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("No findings from the tools that completed. "
                     "Check the tool table: skipped/failed tools mean "
                     "this is not a clean pass.")
    for f in report["findings"][:200]:
        lines.append(f"- **{f['severity']}** `{f['rule_id']}` ({f['tool']}) "
                     f"{f['title']} — {f['file_path']}:{f['start_line']}")
    if len(report["findings"]) > 200:
        lines.append(f"- … {len(report['findings']) - 200} more in report.json")
    lines += ["", "## Limitations", ""] + \
        [f"- {item}" for item in report["limitations"]] + [""]
    return "\n".join(lines)


def to_sarif(findings):
    rules, seen = [], set()
    for f in findings:
        key = f"{f['tool']}/{f['rule_id']}"
        if key not in seen:
            seen.add(key)
            rules.append({"id": f["rule_id"], "name": f["rule_id"],
                          "shortDescription": {"text": f["title"]},
                          "fullDescription": {
                              "text": f["description"] or f["title"]},
                          "help": {"text": f["remediation"]
                                   or "See docs/AUDITOR_FLOW.md."}})
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "GameVerseAuditor",
                                "version": "1.0.0", "rules": rules}},
            "results": [{
                "ruleId": f["rule_id"], "level": level[f["severity"]],
                "message": {"text": f"{f['title']} "
                                    f"[{f['severity']}/{f['category']}] "
                                    f"{f['description']}"},
                "partialFingerprints": {"gvFingerprint": f["fingerprint"]},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f["file_path"] or "."},
                    "region": {"startLine": max(1, f["start_line"])}}}],
            } for f in findings],
        }],
    }


def write_reports(report, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2),
                                     encoding="utf-8")
    (out / "report.md").write_text(to_markdown(report), encoding="utf-8")
    (out / "report.sarif").write_text(
        json.dumps(to_sarif(report["findings"]), indent=2), encoding="utf-8")
    return out


# ----------------------------------------------------------------- callback
def callback_payload(report):
    """Exactly what is POSTed. Findings are already secret-redacted."""
    return {
        # Backend normalizeAuditCallback requires status; omitting it
        # 400'd every callback. Verdict carries PASS/FAIL/INCOMPLETE.
        "status": "completed",
        "summary": (f"Verdict {report.get('verdict', 'INCOMPLETE')}: "
                    f"{report.get('finding_count', 0)} finding(s)"),
        "report_markdown": to_markdown(report),
        "job_id": report.get("job_id", ""),
        "audit_job_id": report.get("audit_job_id", report.get("job_id", "")),
        "submission_id": report.get("submission_id", ""),
        "source_object_key": report.get("source_object_key", ""),
        "policy_version": report.get("policy_version", ""),
        "verdict": report.get("verdict", "INCOMPLETE"),
        "generated_at": report.get("generated_at", ""),
        "severity_counts": report.get("severity_counts", {}),
        "finding_count": report.get("finding_count", 0),
        "archive": report.get("archive", {}),
        "tools": report.get("tools", []),
        "findings": report.get("findings", []),
        "report": report,
    }


def sign_callback(secret, body: bytes, timestamp=None, nonce=None):
    """HMAC-SHA256 over "<timestamp>.<body>" (nonce header is replay id). Returns headers dict.
    The receiver must verify the signature, reject timestamps outside a
    small window (replay), and remember nonces inside that window."""
    ts = str(int(time.time()) if timestamp is None else int(timestamp))
    nonce = nonce or secrets.token_hex(16)
    signed = ts.encode() + b"." + body
    sig = hmac.new(str(secret).encode(), signed, hashlib.sha256).hexdigest()
    return {"x-auditor-timestamp": ts, "x-auditor-nonce": nonce,
            "x-auditor-signature": f"sha256={sig}"}


def verify_callback_signature(secret, timestamp, nonce, body: bytes,
                              signature, max_age_seconds=300, now=None):
    """Reference verifier (backend should implement the same checks plus a
    nonce replay cache). Constant-time compare; stale/future rejected."""
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    current = int(time.time()) if now is None else int(now)
    if abs(current - ts) > max_age_seconds or not nonce:
        return False
    expected = sign_callback(secret, body, ts, nonce)["x-auditor-signature"]
    return hmac.compare_digest(expected, str(signature or ""))


def post_callback(callback_url, secret, report, timeout=30, opener=None,
                  timestamp=None, nonce=None):
    """Returns {status: skipped|sent|failed, reason, http_status}.
    Empty callback_url or empty secret => skipped, honestly, no request.
    Signed with HMAC headers (x-auditor-timestamp/-nonce/-signature).
    The legacy x-auditor-secret header is still sent because the current
    backend authenticates with it; once the backend verifies the HMAC,
    drop the raw-secret header (tracked in docs/AUDITOR_FLOW.md)."""
    if not str(callback_url or "").strip():
        return {"status": "skipped", "http_status": None,
                "reason": "callback_url input is empty; report kept as "
                          "workflow artifact only"}
    if not str(secret or "").strip():
        return {"status": "skipped", "http_status": None,
                "reason": "AUDITOR_CALLBACK_SECRET is not set in the "
                          "auditor repo; report kept as workflow artifact only"}
    try:
        validate_https_url(callback_url, "callback_url")
    except ValueError as exc:
        return {"status": "failed", "http_status": None, "reason": str(exc)}
    body = json.dumps(callback_payload(report)).encode("utf-8")
    headers = {"Content-Type": "application/json",
               "User-Agent": "GameVerse-Auditor/1.0",
               "x-auditor-secret": secret}
    headers.update(sign_callback(secret, body, timestamp, nonce))
    req = urllib.request.Request(callback_url, data=body, method="POST",
                                 headers=headers)
    open_fn = opener.open if opener is not None else \
        urllib.request.build_opener(_HttpsOnlyRedirect).open
    try:
        with open_fn(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
        if 200 <= status < 300:
            return {"status": "sent", "http_status": status,
                    "reason": f"POST {redact_url(callback_url)} -> {status}"}
        return {"status": "failed", "http_status": status,
                "reason": f"callback returned HTTP {status}"}
    except urllib.error.HTTPError as exc:
        return {"status": "failed", "http_status": exc.code,
                "reason": f"callback returned HTTP {exc.code}"}
    except Exception as exc:
        return {"status": "failed", "http_status": None,
                "reason": f"callback POST failed: {exc}"[:300]}


# ---------------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("download-extract")
    p.add_argument("--url", required=True)
    p.add_argument("--archive", required=True)
    p.add_argument("--dest", required=True)
    p.add_argument("--meta", required=True)
    p.add_argument("--expected-sha256", default="",
                   help="if set, downloaded archive SHA-256 must match")

    p = sub.add_parser("scan-builtin")
    p.add_argument("--root", required=True)
    p.add_argument("--out", required=True)

    p = sub.add_parser("write-yara-rules")
    p.add_argument("--out", required=True)

    p = sub.add_parser("record-tool")
    p.add_argument("--tools-dir", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--status", required=True,
                   choices=["completed", "skipped", "failed"])
    p.add_argument("--exit-code", type=int, default=None)
    p.add_argument("--reason", default="")
    p.add_argument("--version", default="")
    p.add_argument("--optional", action="store_true",
                   help="skipped/failed does not block PASS (e.g. codeql)")

    p = sub.add_parser("export-findings")
    p.add_argument("--tools-dir", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--root", default="")

    p = sub.add_parser("report")
    p.add_argument("--job-id", default="")
    p.add_argument("--submission-id", default="")
    p.add_argument("--source-object-key", default="")
    p.add_argument("--policy-version", default="")
    p.add_argument("--source-url", default="")
    p.add_argument("--extract-meta", default="")
    p.add_argument("--tools-dir", required=True)
    p.add_argument("--root", default="")
    p.add_argument("--out-dir", required=True)

    p = sub.add_parser("callback")
    p.add_argument("--report", required=True)
    p.add_argument("--callback-url", default="")
    p.add_argument("--secret-env", default="AUDITOR_CALLBACK_SECRET")
    p.add_argument("--status-out", default="")

    p = sub.add_parser("audit-local")
    p.add_argument("--root", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--job-id", default="local")

    args = ap.parse_args(argv)

    if args.cmd == "download-extract":
        meta = download_and_extract(args.url, args.archive, args.dest,
                                    expected_sha256=args.expected_sha256)
        Path(args.meta).parent.mkdir(parents=True, exist_ok=True)
        Path(args.meta).write_text(json.dumps(meta, indent=2),
                                   encoding="utf-8")
        print(f"archive status={meta['status']} files={meta['files']} "
              f"rejected={len(meta['rejected'])} "
              f"error={meta['error'] or '-'}")
        # Non-zero so the workflow step is visibly not-clean, while
        # continue-on-error lets scanning/reporting still run.
        return 0 if meta["status"] == "extracted" else 2

    if args.cmd == "scan-builtin":
        findings = scan_builtin(args.root)
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(findings, indent=2),
                                  encoding="utf-8")
        print(f"builtin findings={len(findings)}")
        return 0

    if args.cmd == "write-yara-rules":
        print(write_yara_rules(args.out))
        return 0

    if args.cmd == "record-tool":
        record = record_tool(args.tools_dir, args.name, args.status,
                             args.exit_code, args.reason, args.version,
                             required=False if args.optional else None)
        print(f"{record['name']}: {record['status']}")
        return 0

    if args.cmd == "export-findings":
        exported = export_findings(args.tools_dir, args.out_dir, args.root)
        print(f"exported {len(exported)} file(s): {', '.join(exported)}")
        return 0

    if args.cmd == "report":
        meta = {}
        if args.extract_meta and Path(args.extract_meta).exists():
            try:
                meta = json.loads(Path(args.extract_meta).read_text())
            except ValueError:
                meta = {"status": "failed",
                        "error": "extract metadata unreadable"}
        tools, findings = collect_tools(args.tools_dir, args.root)
        report = build_report(args.job_id, args.source_url, meta,
                              tools, findings,
                              submission_id=args.submission_id,
                              source_object_key=args.source_object_key,
                              policy_version=args.policy_version)
        write_reports(report, args.out_dir)
        print(f"verdict={report['verdict']} "
              f"findings={report['finding_count']} "
              f"counts={report['severity_counts']}")
        return 0

    if args.cmd == "callback":
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        result = post_callback(args.callback_url,
                               os.environ.get(args.secret_env, ""), report)
        print(f"callback status={result['status']}: {result['reason']}")
        if args.status_out:
            Path(args.status_out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.status_out).write_text(json.dumps(result, indent=2),
                                             encoding="utf-8")
        return 1 if result["status"] == "failed" else 0

    if args.cmd == "audit-local":
        # Local convenience: built-in rules only; every external tool is
        # recorded skipped, so the verdict can never be a fake PASS.
        tools = [{"name": name, "status": "skipped", "exit_code": None,
                  "reason": "audit-local runs built-in rules only",
                  "version": "", "finding_count": 0,
                  "required": name not in OPTIONAL_TOOLS}
                 for name in EXPECTED_TOOLS if name != "custom"]
        findings = scan_builtin(args.root)
        tools.insert(0, {"name": "custom", "status": "completed",
                         "exit_code": 0, "reason": "built-in rules",
                         "version": "", "finding_count": len(findings),
                         "required": True})
        meta = {"status": "extracted", "format": "directory",
                "files": 0, "total_bytes": 0, "rejected": [], "error": ""}
        report = build_report(args.job_id, "", meta, tools, findings)
        write_reports(report, args.out_dir)
        print(to_markdown(report))
        return 1 if report["verdict"] == "FAIL" else 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
