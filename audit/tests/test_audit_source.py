#!/usr/bin/env python3
"""Tests for audit/scripts/audit-source.py (stdlib unittest only).

Run: python3 audit/tests/test_audit_source.py
 or: python3 -m unittest audit.tests.test_audit_source (from repo root,
     audit/tests has no __init__.py, so the direct path form is canonical)
"""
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
