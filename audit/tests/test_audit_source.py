#!/usr/bin/env python3
"""Tests for audit/scripts/audit-source.py (stdlib unittest only).

Run: python3 audit/tests/test_audit_source.py
 or: python3 -m unittest audit.tests.test_audit_source (from repo root,
     audit/tests has no __init__.py, so the direct path form is canonical)
"""
import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "audit_source", ROOT / "audit/scripts/audit-source.py")
A = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(A)


def make_zip(path, members):
    """members: {name: bytes} or {name: (bytes, external_attr)}"""
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            if isinstance(data, tuple):
                info = zipfile.ZipInfo(name)
                info.external_attr = data[1]
                zf.writestr(info, data[0])
            else:
                zf.writestr(name, data)


class FakeResponse(io.BytesIO):
    def __init__(self, body, headers=None, status=200):
        super().__init__(body)
        self.headers = headers or {}
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, response):
        self.response = response
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        return self.response


class TestUrls(unittest.TestCase):
    def test_https_only(self):
        self.assertEqual(A.validate_https_url("https://example.com/a.zip"),
                         "https://example.com/a.zip")
        for bad in ("http://example.com/a.zip", "file:///etc/passwd",
                    "ftp://x/y", "https://user:pass@example.com/a.zip", ""):
            with self.assertRaises(ValueError, msg=bad):
                A.validate_https_url(bad)

    def test_redact_url_strips_query_and_credentials(self):
        redacted = A.redact_url(
            "https://storage.example.com/src.zip?sig=SECRET&exp=1#frag")
        self.assertEqual(redacted, "https://storage.example.com/src.zip")
        self.assertNotIn("SECRET", redacted)

    def test_download_size_cap_and_http_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "a.zip"
            opener = FakeOpener(FakeResponse(b"x" * 2048))
            with self.assertRaises(ValueError):
                A.download_archive("https://example.com/a.zip", dest,
                                   max_bytes=1024, opener=opener)
            self.assertFalse(dest.exists())  # partial file removed
            with self.assertRaises(ValueError):
                A.download_archive("http://example.com/a.zip", dest,
                                   opener=opener)
            got = A.download_archive(
                "https://example.com/a.zip", dest,
                opener=FakeOpener(FakeResponse(b"hello")))
            self.assertEqual(got["bytes"], 5)
            self.assertEqual(len(got["sha256"]), 64)


class TestSafeExtract(unittest.TestCase):
    def test_zip_ok(self):
        with tempfile.TemporaryDirectory() as d:
            arc, out = Path(d) / "a.zip", Path(d) / "out"
            make_zip(arc, {"game/main.cpp": b"int main(){}",
                           "game/readme.md": b"hi"})
            meta = A.safe_extract(arc, out)
            self.assertEqual(meta["status"], "extracted")
            self.assertEqual(meta["files"], 2)
            self.assertTrue((out / "game/main.cpp").exists())

    def test_zip_traversal_rejects_everything(self):
        with tempfile.TemporaryDirectory() as d:
            arc, out = Path(d) / "a.zip", Path(d) / "out"
            make_zip(arc, {"ok.cpp": b"x", "../evil.cpp": b"x",
                           "/abs.cpp": b"x"})
            meta = A.safe_extract(arc, out)
            self.assertEqual(meta["status"], "rejected")
            self.assertEqual(len(meta["rejected"]), 2)
            self.assertFalse((out / "ok.cpp").exists())  # nothing extracted
            self.assertFalse((Path(d) / "evil.cpp").exists())

    def test_zip_symlink_executable_ext_and_exec_bit_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            arc, out = Path(d) / "a.zip", Path(d) / "out"
            symlink_attr = (0o120777 << 16)
            exec_attr = (0o100755 << 16)
            make_zip(arc, {
                "link.cpp": (b"/etc/passwd", symlink_attr),
                "payload.exe": b"MZ",
                "run.sh": b"#!/bin/sh",
                "tool": (b"binary", exec_attr),
            })
            meta = A.safe_extract(arc, out)
            self.assertEqual(meta["status"], "rejected")
            reasons = {r["path"]: r["reason"] for r in meta["rejected"]}
            self.assertIn("symlink", reasons["link.cpp"])
            self.assertIn("executable", reasons["payload.exe"])
            self.assertIn("executable", reasons["run.sh"])
            self.assertIn("executable permission", reasons["tool"])
            self.assertEqual(list(out.iterdir()), [])

    def test_tar_traversal_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            arc, out = Path(d) / "a.tar.gz", Path(d) / "out"
            with tarfile.open(arc, "w:gz") as tf:
                info = tarfile.TarInfo("../evil.cpp")
                info.size = 1
                tf.addfile(info, io.BytesIO(b"x"))
                link = tarfile.TarInfo("link.cpp")
                link.type = tarfile.SYMTYPE
                link.linkname = "/etc/passwd"
                tf.addfile(link)
                ok = tarfile.TarInfo("main.cpp")
                ok.size = 1
                tf.addfile(ok, io.BytesIO(b"x"))
            meta = A.safe_extract(arc, out)
            self.assertEqual(meta["status"], "rejected")
            self.assertEqual(len(meta["rejected"]), 2)
            self.assertFalse((out / "main.cpp").exists())

    def test_tar_ok_and_unknown_format(self):
        with tempfile.TemporaryDirectory() as d:
            arc, out = Path(d) / "a.tar", Path(d) / "out"
            with tarfile.open(arc, "w") as tf:
                info = tarfile.TarInfo("src/main.cpp")
                info.size = 2
                tf.addfile(info, io.BytesIO(b"hi"))
            self.assertEqual(A.safe_extract(arc, out)["status"], "extracted")
            junk = Path(d) / "junk.bin"
            junk.write_bytes(b"not an archive")
            meta = A.safe_extract(junk, Path(d) / "out2")
            self.assertEqual(meta["status"], "failed")
            self.assertIn("unsupported", meta["error"])


class TestBuiltinScan(unittest.TestCase):
    def test_secrets_redacted_and_cpp_rules(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "main.cpp").write_text(
                'const char* api_key = "abcd1234efgh5678ijkl";\n'
                "void f(char* d, const char* s) { strcpy(d, s); system(s); }\n")
            (root / "CMakeLists.txt").write_text(
                "file(DOWNLOAD https://example.com/x.zip x.zip)\n")
            findings = A.scan_builtin(root)
            rules = {f["rule_id"] for f in findings}
            self.assertTrue({"GV-SECRET-004", "GV-CPP-001", "GV-CPP-002",
                             "GV-CMAKE-002"} <= rules)
            self.assertNotIn("abcd1234", json.dumps(findings))

    def test_clean_tree_no_high_findings(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "main.cpp").write_text(
                "#include <string>\nstd::string greet() { return \"hi\"; }\n")
            bad = [f for f in A.scan_builtin(d)
                   if A.SEV_INT[f["severity"]] >= A.SEV_INT["high"]]
            self.assertEqual(bad, [])


class TestParsers(unittest.TestCase):
    def test_cppcheck_xml(self):
        xml = """<?xml version="1.0"?><results><errors>
        <error id="bufferAccessOutOfBounds" severity="error"
               msg="Array index out of bounds" verbose="detail">
          <location file="/src/main.cpp" line="7"/></error>
        </errors></results>"""
        got = A.parse_cppcheck_xml(xml, "/src")
        self.assertEqual(got[0]["severity"], "high")  # error -> high
        self.assertEqual(got[0]["file_path"], "main.cpp")
        self.assertEqual(got[0]["start_line"], 7)

    def test_clang_tidy(self):
        text = ("/src/main.cpp:3:5: warning: use of strcpy "
                "[bugprone-unsafe-functions]\n"
                "/src/main.cpp:3:5: note: expanded from macro [x]\n")
        got = A.parse_clang_tidy(text, "/src")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["rule_id"], "bugprone-unsafe-functions")

    def test_gitleaks_secret_never_copied(self):
        text = json.dumps([{"RuleID": "generic-api-key",
                            "Description": "Generic API Key",
                            "File": "config.txt", "StartLine": 2,
                            "Secret": "SUPERSECRETVALUE",
                            "Match": "api_key=SUPERSECRETVALUE"}])
        got = A.parse_gitleaks_json(text)
        self.assertEqual(got[0]["severity"], "critical")
        self.assertNotIn("SUPERSECRETVALUE", json.dumps(got))

    def test_osv_and_trivy(self):
        osv = json.dumps({"results": [{
            "source": {"path": "/src/package-lock.json"},
            "packages": [{"package": {"name": "lodash", "version": "1.0"},
                          "vulnerabilities": [{
                              "id": "GHSA-x", "summary": "bad",
                              "database_specific": {"severity": "HIGH"}}]}]}]})
        got = A.parse_osv_json(osv, "/src")
        self.assertEqual((got[0]["severity"], got[0]["file_path"]),
                         ("high", "package-lock.json"))
        trivy = json.dumps({"Results": [{
            "Target": "package-lock.json",
            "Vulnerabilities": [{"VulnerabilityID": "CVE-1",
                                 "PkgName": "lodash",
                                 "InstalledVersion": "1.0",
                                 "Severity": "CRITICAL", "Title": "rce",
                                 "FixedVersion": "2.0"}],
            "Secrets": [{"RuleID": "aws-key", "Title": "AWS",
                         "Severity": "CRITICAL", "StartLine": 1,
                         "Match": "AKIA-SECRET"}]}]})
        got = A.parse_trivy_json(trivy)
        self.assertEqual(len(got), 2)
        self.assertNotIn("AKIA-SECRET", json.dumps(got))

    def test_clamav_yara_custom(self):
        got = A.parse_clamav("/src/a.bin: Eicar-Signature FOUND\n", "/src")
        self.assertEqual(got[0]["severity"], "critical")
        got = A.parse_yara("GV_Private_Key_Material /src/key.txt\n", "/src")
        self.assertEqual(got[0]["file_path"], "key.txt")
        # run-audit.py report shape
        text = json.dumps({"findings": [{
            "analyzer_name": "gv-custom-cpp", "analyzer_rule_id": "GV-CPP-001",
            "title": "strcpy", "severity": "high",
            "category": "memory_safety", "file_path": "main.cpp",
            "start_line": 4, "fingerprint": "abc", "secret": "nope"}]})
        got = A.parse_custom_json(text)
        self.assertEqual(got[0]["tool"], "gv-custom-cpp")
        self.assertNotIn("nope", json.dumps(got))


class TestReportAndVerdict(unittest.TestCase):
    def _tools(self, status="completed"):
        return [{"name": n, "status": status, "exit_code": 0,
                 "reason": "", "version": "", "finding_count": 0}
                for n in A.EXPECTED_TOOLS]

    def test_verdict_never_fake_pass(self):
        self.assertEqual(A.verdict_for([], self._tools()), "PASS")
        skipped = self._tools()
        skipped[0]["status"] = "skipped"
        self.assertEqual(A.verdict_for([], skipped), "INCOMPLETE")
        failed = self._tools()
        failed[1]["status"] = "failed"
        self.assertEqual(A.verdict_for([], failed), "INCOMPLETE")
        high = [A.make_finding("t", "R", "x", "high", "security", "a.cpp")]
        self.assertEqual(A.verdict_for(high, self._tools()), "FAIL")
        self.assertEqual(A.verdict_for([], self._tools(), "rejected"), "FAIL")
        medium = [A.make_finding("t", "R", "x", "medium", "security", "a.cpp")]
        self.assertEqual(A.verdict_for(medium, self._tools()), "PASS")
    def test_scene_only_na_skips_pass_but_install_fail_incomplete(self):
        tools = [{"name": "custom", "status": "completed", "required": True},
                 {"name": "cppcheck", "status": "skipped", "required": True,
                  "reason": "no C/C++ sources"},
                 {"name": "build", "status": "skipped", "required": False,
                  "reason": "no CMakeLists.txt found"}]
        self.assertEqual(A.verdict_for([], tools), "PASS")
        tools[1]["reason"] = "cppcheck not installed (apt install failed)"
        self.assertEqual(A.verdict_for([], tools), "INCOMPLETE")
        rep = A.build_report("j", "", {"status": "extracted", "rejected": []},
                             tools[:1], [])
        payload = A.callback_payload(rep)
        self.assertEqual(payload["status"], "completed")
        self.assertIn("Verdict PASS", payload["summary"])
        self.assertIn("Verdict: **PASS**", payload["report_markdown"])

    def test_collect_tools_missing_status_is_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            tools, findings = A.collect_tools(d)
            self.assertTrue(all(t["status"] == "skipped" for t in tools))
            self.assertEqual(findings, [])
            # completed but no output file -> downgraded to failed
            A.record_tool(d, "gitleaks", "completed", 0)
            tools, _ = A.collect_tools(d)
            gitleaks = [t for t in tools if t["name"] == "gitleaks"][0]
            self.assertEqual(gitleaks["status"], "failed")

    def test_report_markdown_sarif_and_counts(self):
        with tempfile.TemporaryDirectory() as d:
            tools_dir, out = Path(d) / "tools", Path(d) / "report"
            A.record_tool(tools_dir, "custom", "completed", 0,
                          reason="built-in rules")
            (tools_dir / "custom.json").write_text(json.dumps(
                A.scan_builtin(self._dirty_tree(d))))
            tools, findings = A.collect_tools(tools_dir)
            report = A.build_report(
                "job-1", "https://example.com/src.zip?sig=SECRET",
                {"status": "extracted", "format": "zip", "files": 1,
                 "total_bytes": 10, "rejected": [], "error": ""},
                tools, findings)
            self.assertEqual(report["verdict"], "FAIL")  # strcpy = high
            self.assertGreaterEqual(report["severity_counts"]["high"], 1)
            self.assertNotIn("SECRET", json.dumps(report))
            A.write_reports(report, out)
            md = (out / "report.md").read_text()
            self.assertIn("FAIL", md)
            self.assertIn("skipped", md)  # other tools honestly listed
            sarif = json.loads((out / "report.sarif").read_text())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue(sarif["runs"][0]["results"])

    def _dirty_tree(self, base):
        root = Path(base) / "src"
        root.mkdir(exist_ok=True)
        (root / "main.cpp").write_text(
            "void f(char* d, const char* s) { strcpy(d, s); }\n")
        return root

    def test_rejected_archive_becomes_critical_finding(self):
        report = A.build_report(
            "job-2", "https://example.com/a.zip",
            {"status": "rejected", "format": "zip", "files": 0,
             "total_bytes": 0, "error": "",
             "rejected": [{"path": "../evil", "reason": "path traversal (..)"}]},
            self._tools(), [])
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["severity_counts"]["critical"], 1)


class TestCallback(unittest.TestCase):
    def _report(self):
        return A.build_report("job-3", "", {"status": "extracted",
                                            "rejected": [], "error": ""},
                              [], [])

    def test_skip_honestly_when_empty(self):
        report = self._report()
        self.assertEqual(A.post_callback("", "secret", report)["status"],
                         "skipped")
        self.assertEqual(
            A.post_callback("https://example.com/cb", "", report)["status"],
            "skipped")

    def test_http_callback_refused(self):
        result = A.post_callback("http://example.com/cb", "secret",
                                 self._report())
        self.assertEqual(result["status"], "failed")

    def test_post_sends_secret_header_and_payload(self):
        opener = FakeOpener(FakeResponse(b"{}", status=202))
        result = A.post_callback("https://example.com/cb", "s3cr3t",
                                 self._report(), opener=opener)
        self.assertEqual(result["status"], "sent")
        req = opener.requests[0]
        self.assertEqual(req.get_header("X-auditor-secret"), "s3cr3t")
        payload = json.loads(req.data.decode())
        self.assertEqual(payload["job_id"], "job-3")
        self.assertIn("verdict", payload)
        self.assertNotIn("s3cr3t", req.data.decode())

    def test_yara_rules_written(self):
        with tempfile.TemporaryDirectory() as d:
            path = A.write_yara_rules(Path(d) / "fallback.yar")
            self.assertIn("GV_Private_Key_Material", Path(path).read_text())


class TestCli(unittest.TestCase):
    def test_audit_local_and_record_tool_cli(self):
        with tempfile.TemporaryDirectory() as d:
            src, out = Path(d) / "src", Path(d) / "out"
            src.mkdir()
            (src / "main.cpp").write_text("int main() { return 0; }\n")
            rc = A.main(["audit-local", "--root", str(src),
                         "--out-dir", str(out), "--job-id", "local-1"])
            self.assertEqual(rc, 0)
            report = json.loads((out / "report.json").read_text())
            # external tools skipped locally -> INCOMPLETE, never PASS
            self.assertEqual(report["verdict"], "INCOMPLETE")
            self.assertTrue((out / "report.md").exists())
            self.assertTrue((out / "report.sarif").exists())


def _load_script(name, filename):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "audit/scripts" / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PROJECTS = ROOT / "audit/tests/projects"


class TestHmacCallback(unittest.TestCase):
    def _report(self):
        return A.build_report("job-hmac", "", {"status": "extracted",
                                               "rejected": [], "error": ""},
                              [], [])

    def test_sign_verify_tamper_and_stale(self):
        body = b'{"job_id":"job-hmac"}'
        headers = A.sign_callback("s3cr3t", body, timestamp=1_700_000_000,
                                  nonce="abc123")
        self.assertEqual(headers["x-auditor-timestamp"], "1700000000")
        self.assertTrue(headers["x-auditor-signature"].startswith("sha256="))
        self.assertTrue(A.verify_callback_signature(
            "s3cr3t", "1700000000", "abc123", body,
            headers["x-auditor-signature"], now=1_700_000_100))
        # tampered body / wrong secret / stale timestamp all rejected
        self.assertFalse(A.verify_callback_signature(
            "s3cr3t", "1700000000", "abc123", body + b"x",
            headers["x-auditor-signature"], now=1_700_000_100))
        self.assertFalse(A.verify_callback_signature(
            "wrong", "1700000000", "abc123", body,
            headers["x-auditor-signature"], now=1_700_000_100))
        self.assertFalse(A.verify_callback_signature(
            "s3cr3t", "1700000000", "abc123", body,
            headers["x-auditor-signature"], now=1_700_001_000))

    def test_post_callback_sends_hmac_headers(self):
        opener = FakeOpener(FakeResponse(b"{}", status=200))
        result = A.post_callback("https://example.com/cb", "s3cr3t",
                                 self._report(), opener=opener,
                                 timestamp=1_700_000_000, nonce="n0nce")
        self.assertEqual(result["status"], "sent")
        req = opener.requests[0]
        self.assertEqual(req.get_header("X-auditor-timestamp"), "1700000000")
        self.assertEqual(req.get_header("X-auditor-nonce"), "n0nce")
        self.assertTrue(A.verify_callback_signature(
            "s3cr3t", "1700000000", "n0nce", req.data,
            req.get_header("X-auditor-signature"), now=1_700_000_050))


class TestOptionalToolsAndExport(unittest.TestCase):
    def test_optional_skipped_does_not_block_pass(self):
        tools = [{"name": n, "status": "completed", "required": True}
                 for n in A.EXPECTED_TOOLS if n not in A.OPTIONAL_TOOLS]
        tools += [{"name": n, "status": "skipped", "required": False}
                  for n in A.OPTIONAL_TOOLS]
        self.assertEqual(A.verdict_for([], tools), "PASS")
        # but a completed optional tool's blocking finding still fails
        high = [A.make_finding("codeql", "R", "x", "high", "security", "a.cpp")]
        self.assertEqual(A.verdict_for(high, tools), "FAIL")

    def test_export_findings_redacts_and_gate_collects(self):
        with tempfile.TemporaryDirectory() as d:
            tools_dir, export = Path(d) / "tools", Path(d) / "export"
            A.record_tool(tools_dir, "gitleaks", "completed", 1)
            (tools_dir / "gitleaks.json").write_text(json.dumps([{
                "RuleID": "generic", "Description": "key", "File": "c.txt",
                "StartLine": 1, "Secret": "RAWSECRETVALUE"}]))
            (tools_dir / "apt-versions-malware-secret.txt").write_text(
                "yara=4.5.0\n")
            exported = A.export_findings(tools_dir, export)
            self.assertIn("gitleaks.findings.json", exported)
            self.assertIn("apt-versions-malware-secret.txt", exported)
            blob = "".join(f.read_text() for f in export.iterdir())
            self.assertNotIn("RAWSECRETVALUE", blob)
            self.assertFalse((export / "gitleaks.json").exists())
            tools, findings = A.collect_tools(export)
            gitleaks = [t for t in tools if t["name"] == "gitleaks"][0]
            self.assertEqual(gitleaks["status"], "completed")
            self.assertEqual(len(findings), 1)
            codeql = [t for t in tools if t["name"] == "codeql"][0]
            self.assertEqual((codeql["status"], codeql["required"]),
                             ("skipped", False))

    def test_parse_sarif(self):
        sarif = json.dumps({"runs": [{
            "tool": {"driver": {"rules": [{
                "id": "cpp/overflow", "shortDescription": {"text": "Overflow"},
                "properties": {"security-severity": "9.1"}}]}},
            "results": [{"ruleId": "cpp/overflow", "level": "error",
                         "message": {"text": "overflow here"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "src/main.cpp"},
                             "region": {"startLine": 9}}}]}]}]})
        got = A.parse_sarif_json(sarif)
        self.assertEqual(got[0]["severity"], "critical")  # CVSS >= 9
        self.assertEqual(got[0]["file_path"], "src/main.cpp")


class TestProjectFixtures(unittest.TestCase):
    def test_clean_vulnerable_secret_fixtures(self):
        clean = A.scan_builtin(PROJECTS / "clean")
        self.assertEqual([f for f in clean
                          if A.SEV_INT[f["severity"]] >= A.SEV_INT["high"]],
                         [])
        rules = {f["rule_id"] for f in A.scan_builtin(PROJECTS / "vulnerable")}
        self.assertTrue({"GV-CPP-001", "GV-CPP-002", "GV-CMAKE-002"} <= rules)
        secret = A.scan_builtin(PROJECTS / "secret")
        self.assertIn("GV-SECRET-004", {f["rule_id"] for f in secret})
        self.assertNotIn("fake-test-credential", json.dumps(secret))

    def test_eicar_fixture_is_txt_only(self):
        eicar = PROJECTS / "eicar/eicar.txt"
        self.assertIn("EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
                      eicar.read_text())
        others = [p for p in PROJECTS.rglob("*") if p.is_file()
                  and p != eicar
                  and "EICAR-STANDARD" in p.read_text(errors="ignore")
                  and p.name != "README.md"]
        self.assertEqual(others, [])

    def test_archive_fixture_manifest(self):
        manifest = json.loads(
            (PROJECTS / "archive/manifest.json").read_text())
        for case in manifest["cases"]:
            with tempfile.TemporaryDirectory() as d:
                arc, out = Path(d) / "a.zip", Path(d) / "out"
                members = {}
                for name in case["members"]:
                    if case.get("symlink"):
                        members[name] = (b"/etc/passwd", 0o120777 << 16)
                    elif case.get("exec_bit"):
                        members[name] = (b"x", 0o100755 << 16)
                    else:
                        members[name] = b"x"
                make_zip(arc, members)
                meta = A.safe_extract(arc, out)
                self.assertEqual(meta["status"], case["expected"],
                                 case["name"])


class TestRuntimeChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.R = _load_script("runtime_checks", "runtime-checks.py")

    def test_wasm_inspect_valid_and_invalid(self):
        # Minimal module: magic+version, import section env.system func.
        def leb(n):
            out = bytearray()
            while True:
                b = n & 0x7F
                n >>= 7
                out.append(b | (0x80 if n else 0))
                if not n:
                    return bytes(out)
        imp = leb(1) + leb(3) + b"env" + leb(6) + b"system" + b"\x00\x00"
        module = b"\x00asm\x01\x00\x00\x00" + b"\x02" + leb(len(imp)) + imp
        info = self.R.inspect_wasm_bytes(module)
        self.assertTrue(info["valid"], info)
        self.assertEqual(info["imports"][0]["name"], "system")
        self.assertFalse(self.R.inspect_wasm_bytes(b"not wasm")["valid"])
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "game.wasm").write_bytes(module)
            status, _, findings, _ = self.R.wasm_inspect(d)
            self.assertEqual(status, "completed")
            self.assertEqual(findings[0]["rule_id"], "GV-WASM-002")
        status, _, _, _ = self.R.wasm_inspect(PROJECTS / "clean")
        self.assertEqual(status, "skipped")  # no wasm files

    def test_sanitizer_compile_and_auditor_harness(self):
        if not self.R.find_compiler():
            self.skipTest("no C++ compiler on this machine")
        status, reason, findings, details = \
            self.R.sanitizer_compile(PROJECTS / "clean")
        self.assertEqual(status, "completed", reason)
        self.assertEqual(details["files_checked"], 1)
        h_status, h_reason, _ = self.R.run_auditor_harness()
        self.assertEqual(h_status, "completed", h_reason)


class TestSbomLicenseAndBenchmark(unittest.TestCase):
    def test_sbom_clean_fixture(self):
        S = _load_script("sbom_license", "sbom-license.py")
        result = S.run(PROJECTS / "clean")
        names = {c["name"] for c in result["components"]}
        self.assertIn("left-pad-fixture", names)
        self.assertEqual(result["project_licenses"][0]["license"], "MIT")
        self.assertEqual(result["sbom"]["bomFormat"], "CycloneDX")
        self.assertEqual(S.detect_license("Apache License Version 2.0"),
                         "Apache-2.0")
        self.assertEqual(S.detect_license(""), "unknown")

    def test_manifest_parsers(self):
        S = _load_script("sbom_license2", "sbom-license.py")
        self.assertEqual(S.parse_requirements("flask==3.0\n# c\n", "r")[0]
                         ["version"], "3.0")
        self.assertEqual(S.parse_go_mod(
            "module x\nrequire github.com/a/b v1.2.3\n", "go.mod")[0]
            ["name"], "github.com/a/b")
        cmake = S.parse_cmake_fetchcontent(
            "FetchContent_Declare(foo URL https://example.com/foo.zip)",
            "CMakeLists.txt")
        self.assertIn("unpinned_url", cmake[0])

    def test_benchmark_smoke(self):
        B = _load_script("benchmark", "benchmark.py")
        result = B.run_benchmark(PROJECTS / "clean", iterations=2)
        self.assertIn("scan_builtin", result["results"])
        self.assertGreaterEqual(
            result["results"]["sbom_license"]["components"], 1)


class TestWorkflowShape(unittest.TestCase):
    def test_split_jobs_codeql_off_and_secret_isolation(self):
        text = (ROOT / "audit/workflows/audit-source.yml").read_text()
        for job in ("validate", "malware-secret", "dependency", "static",
                    "build-wasm", "runtime", "codeql", "gate",
                    "report-callback"):
            self.assertIn(f"\n  {job}:", text)
        self.assertIn("enable_codeql", text)
        self.assertIn("default: false", text)
        self.assertIn("github/codeql-action/init@v3", text)
        self.assertIn("actions/checkout@v4", text)
        self.assertIn("TODO: pin", text)  # SHA-pin TODO is explicit
        self.assertNotIn("pull_request_target", text)
        # Secret referenced exactly once, inside report-callback.
        self.assertEqual(text.count("secrets.AUDITOR_CALLBACK_SECRET"), 1)
        self.assertGreater(text.index("secrets.AUDITOR_CALLBACK_SECRET"),
                           text.index("\n  report-callback:"))


class TestSourceSha256AndDispatchIds(unittest.TestCase):
    def _zip_bytes(self, d):
        arc = Path(d) / "src.zip"
        make_zip(arc, {"main.cpp": b"int main(){}"})
        return arc.read_bytes()

    def test_sha256_match_extracts_mismatch_extracts_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            body = self._zip_bytes(d)
            digest = hashlib.sha256(body).hexdigest()
            meta = A.download_and_extract(
                "https://example.com/src.zip", Path(d) / "a1",
                Path(d) / "out1", expected_sha256=digest.upper(),
                opener=FakeOpener(FakeResponse(body)))
            self.assertEqual(meta["status"], "extracted")
            self.assertTrue(meta["sha256_verified"])
            self.assertTrue((Path(d) / "out1/main.cpp").exists())
            meta = A.download_and_extract(
                "https://example.com/src.zip", Path(d) / "a2",
                Path(d) / "out2", expected_sha256="0" * 64,
                opener=FakeOpener(FakeResponse(body)))
            self.assertEqual(meta["status"], "failed")
            self.assertIn("source_sha256 mismatch", meta["error"])
            self.assertFalse(meta["sha256_verified"])
            self.assertEqual(list((Path(d) / "out2").iterdir()), [])
            # invalid format and legacy no-hash path
            meta = A.download_and_extract(
                "https://example.com/src.zip", Path(d) / "a3",
                Path(d) / "out3", expected_sha256="not-hex",
                opener=FakeOpener(FakeResponse(body)))
            self.assertEqual(meta["status"], "failed")
            self.assertIn("64 hex", meta["error"])
            meta = A.download_and_extract(
                "https://example.com/src.zip", Path(d) / "a4",
                Path(d) / "out4", opener=FakeOpener(FakeResponse(body)))
            self.assertEqual(meta["status"], "extracted")
            self.assertFalse(meta["sha256_verified"])  # legacy: unverified

    def test_report_and_callback_echo_dispatch_ids(self):
        report = A.build_report(
            "job-9", "https://example.com/src.zip?sig=SECRET",
            {"status": "extracted", "rejected": [], "error": "",
             "archive_sha256": "a" * 64, "expected_sha256": "a" * 64,
             "sha256_verified": True},
            [], [], submission_id="sub-1",
            source_object_key="submissions/sub-1/source.zip",
            policy_version="policy-v3")
        self.assertEqual(report["audit_job_id"], "job-9")
        self.assertEqual(report["submission_id"], "sub-1")
        self.assertTrue(report["archive"]["sha256_verified"])
        payload = A.callback_payload(report)
        self.assertEqual(payload["source_object_key"],
                         "submissions/sub-1/source.zip")
        self.assertEqual(payload["policy_version"], "policy-v3")
        self.assertNotIn("SECRET", json.dumps(report))

    def test_workflow_dispatch_inputs_and_legacy_compat(self):
        text = (ROOT / "audit/workflows/audit-source.yml").read_text()
        for name in ("submission_id", "audit_job_id", "source_object_key",
                     "source_sha256", "policy_version",
                     "source_url", "job_id"):
            self.assertIn(f"      {name}:", text)
        self.assertIn("inputs.audit_job_id || inputs.job_id", text)
        self.assertIn("--expected-sha256", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
