#!/usr/bin/env python3
"""SBOM + license inventory for the GameVerse auditor. Stdlib only.

Parses dependency manifests found in an extracted source tree
(package.json / package-lock.json, requirements.txt, Cargo.toml,
go.mod, CMake FetchContent) and license files/fields, then writes:
  --sbom-out     CycloneDX-shaped JSON (bomFormat CycloneDX, spec 1.5
                 subset: components with name/version/purl/licenses)
  --out          {status, reason, findings, components} for the gate job
                 (tool name "sbom-license" in audit-source.py)

Honesty: this is a manifest inventory, not a resolved dependency graph.
Transitive deps appear only when a lockfile lists them. License
identification is keyword matching on license text/fields, not legal
advice; unknown and strong-copyleft licenses are flagged for review.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "build", "dist", "target",
             "__pycache__"}
MAX_MANIFESTS = 100

# Strong copyleft / source-available: review before redistribution.
REVIEW_LICENSES = {"GPL-2.0", "GPL-3.0", "AGPL-3.0", "LGPL-2.1",
                   "LGPL-3.0", "SSPL-1.0", "BUSL-1.1"}
LICENSE_KEYWORDS = [
    ("AGPL-3.0", ("gnu affero general public license",)),
    ("GPL-3.0", ("gnu general public license", "version 3")),
    ("GPL-2.0", ("gnu general public license", "version 2")),
    ("LGPL-3.0", ("gnu lesser general public license", "version 3")),
    ("Apache-2.0", ("apache license", "version 2.0")),
    ("MIT", ("mit license", "permission is hereby granted, free of charge")),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms",
                      "neither the name")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms",)),
    ("ISC", ("isc license",)),
    ("MPL-2.0", ("mozilla public license", "2.0")),
    ("Unlicense", ("the unlicense", "free and unencumbered software")),
]


def detect_license(text):
    """Keyword SPDX-ish identification. Returns identifier or 'unknown'."""
    low = " ".join(str(text or "").lower().split())
    if not low:
        return "unknown"
    for spdx, needles in LICENSE_KEYWORDS:
        if all(n in low for n in needles):
            return spdx
    # Bare SPDX identifier as a manifest field, e.g. "MIT" / "Apache-2.0".
    token = str(text).strip()
    if re.fullmatch(r"[A-Za-z0-9.+-]{2,30}", token):
        return token
    return "unknown"


def _component(name, version, ecosystem, license_id="unknown", source=""):
    name, version = str(name).strip(), str(version or "").strip()
    purl_type = {"npm": "npm", "pypi": "pypi", "cargo": "cargo",
                 "golang": "golang", "cmake": "generic"}.get(
                     ecosystem, "generic")
    purl = f"pkg:{purl_type}/{name}" + (f"@{version}" if version else "")
    return {"name": name, "version": version, "ecosystem": ecosystem,
            "license": license_id or "unknown", "purl": purl,
            "source": source}


def parse_package_json(text, source):
    data = json.loads(text)
    out = []
    for field in ("dependencies", "devDependencies", "peerDependencies"):
        for name, version in (data.get(field) or {}).items():
            out.append(_component(name, version, "npm", source=source))
    return out


def parse_package_lock(text, source):
    data = json.loads(text)
    out = []
    packages = data.get("packages") or {}
    for path, info in packages.items():
        if not path or not isinstance(info, dict):
            continue  # root package entry
        name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
        out.append(_component(name, info.get("version", ""), "npm",
                              info.get("license", "unknown"), source))
    return out


def parse_requirements(text, source):
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*"
                     r"(?:(==|>=|<=|~=|!=|>|<)\s*([^\s;,]+))?", line)
        if m:
            version = m.group(3) if m.group(2) == "==" else (
                f"{m.group(2)}{m.group(3)}" if m.group(2) else "")
            out.append(_component(m.group(1), version, "pypi",
                                  source=source))
    return out


def parse_cargo_toml(text, source):
    out, in_deps = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_deps = bool(re.match(
                r"\[(dependencies|dev-dependencies|build-dependencies)\]",
                stripped))
            continue
        if in_deps:
            m = re.match(r'^([A-Za-z0-9_-]+)\s*=\s*(.+)$', stripped)
            if m:
                rest = m.group(2)
                ver = re.search(r'version\s*=\s*"([^"]+)"', rest) or \
                    re.match(r'"([^"]+)"', rest)
                out.append(_component(m.group(1),
                                      ver.group(1) if ver else "",
                                      "cargo", source=source))
    return out


def parse_go_mod(text, source):
    out, in_block = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "require (":
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        m = re.match(r"^(?:require\s+)?([\w./-]+)\s+(v[\w.+-]+)", stripped)
        if m and (in_block or stripped.startswith("require ")):
            out.append(_component(m.group(1), m.group(2), "golang",
                                  source=source))
    return out


def parse_cmake_fetchcontent(text, source):
    out = []
    for m in re.finditer(r"FetchContent_Declare\s*\(\s*([\w-]+)(.*?)\)",
                         text, re.S | re.I):
        body = m.group(2)
        url = re.search(r"URL\s+(\S+)", body)
        tag = re.search(r"GIT_TAG\s+(\S+)", body)
        out.append(_component(m.group(1),
                              tag.group(1) if tag else "",
                              "cmake", source=source))
        if url and "EXPECTED_HASH" not in body.upper():
            out[-1]["unpinned_url"] = url.group(1)[:200]
    return out


MANIFEST_PARSERS = {
    "package.json": parse_package_json,
    "package-lock.json": parse_package_lock,
    "requirements.txt": parse_requirements,
    "Cargo.toml": parse_cargo_toml,
    "go.mod": parse_go_mod,
    "CMakeLists.txt": parse_cmake_fetchcontent,
}
LICENSE_NAMES = {"license", "license.md", "license.txt", "licence",
                 "copying", "notice"}


def collect_components(root):
    """Returns (components, project_licenses, parse_errors)."""
    root = Path(root)
    components, licenses, errors = [], [], []
    seen_manifests = 0
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS
                   and not os.path.islink(os.path.join(dirpath, d))]
        for name in sorted(files):
            path = Path(dirpath) / name
            rel = str(path.relative_to(root)).replace(os.sep, "/")
            if name.lower() in LICENSE_NAMES or \
                    name.lower().startswith(("license-", "license.")):
                try:
                    text = path.read_text(encoding="utf-8",
                                          errors="ignore")[:20000]
                except OSError:
                    continue
                licenses.append({"path": rel,
                                 "license": detect_license(text)})
                continue
            parser = MANIFEST_PARSERS.get(name)
            if not parser or seen_manifests >= MAX_MANIFESTS:
                continue
            seen_manifests += 1
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
                components.extend(parser(text, rel))
            except (OSError, ValueError) as exc:
                errors.append({"path": rel, "error": str(exc)[:200]})
    # Dedupe by purl, preferring a known license.
    by_purl = {}
    for comp in components:
        old = by_purl.get(comp["purl"])
        if old is None or (old["license"] == "unknown"
                           and comp["license"] != "unknown"):
            by_purl[comp["purl"]] = comp
    return sorted(by_purl.values(), key=lambda c: c["purl"]), licenses, errors


def license_findings(components, project_licenses):
    findings = []

    def add(rule, title, severity, path, description):
        findings.append({"tool": "sbom-license", "rule_id": rule,
                         "title": title, "severity": severity,
                         "category": "license", "file_path": path,
                         "start_line": 0, "description": description,
                         "remediation": "Confirm license terms before "
                                        "publishing/redistribution.",
                         "fingerprint": f"{rule}:{path}:{title}"})

    for lic in project_licenses:
        if lic["license"] == "unknown":
            add("GV-LICENSE-001", "Unrecognized project license text",
                "low", lic["path"],
                "License file present but not identified; manual review.")
        elif lic["license"] in REVIEW_LICENSES:
            add("GV-LICENSE-002",
                f"Strong-copyleft project license: {lic['license']}",
                "medium", lic["path"],
                "Copyleft obligations may affect redistribution; "
                "legal review required (not legal advice).")
    if components and not project_licenses:
        add("GV-LICENSE-003", "Dependencies present but no LICENSE file",
            "low", ".",
            "No project license file found alongside dependency "
            "manifests.")
    for comp in components:
        if comp["license"] in REVIEW_LICENSES:
            add("GV-LICENSE-002",
                f"Strong-copyleft dependency: {comp['name']} "
                f"({comp['license']})", "medium", comp["source"],
                "Copyleft dependency; legal review required.")
        if comp.get("unpinned_url"):
            add("GV-LICENSE-004",
                f"FetchContent download without EXPECTED_HASH: "
                f"{comp['name']}", "medium", comp["source"],
                "Pin URL + EXPECTED_HASH for supply-chain integrity.")
    return findings


def build_sbom(components, project_licenses):
    """CycloneDX 1.5-shaped subset (stdlib; not schema-validated here)."""
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"tools": [{"vendor": "GameVerse", "name":
                                "sbom-license.py", "version": "1.0.0"}],
                     "component": {"type": "application",
                                   "name": "audited-source",
                                   "licenses": [{"license": {"id": lic}}
                                                for lic in
                                                sorted({l["license"] for l
                                                        in project_licenses})
                                                if lic != "unknown"]}},
        "components": [{
            "type": "library", "name": c["name"],
            "version": c["version"], "purl": c["purl"],
            "licenses": ([{"license": {"id": c["license"]}}]
                         if c["license"] != "unknown" else []),
            "properties": [{"name": "gv:ecosystem", "value": c["ecosystem"]},
                           {"name": "gv:manifest", "value": c["source"]}],
        } for c in components],
    }


def run(root):
    components, licenses, errors = collect_components(root)
    findings = license_findings(components, licenses)
    status = "completed"
    reason = (f"{len(components)} component(s), "
              f"{len(licenses)} license file(s), "
              f"{len(errors)} manifest parse error(s); manifest inventory "
              f"only, not a resolved graph")
    if errors:
        findings.append({"tool": "sbom-license", "rule_id": "GV-LICENSE-000",
                         "title": "Manifest parse error", "severity": "low",
                         "category": "license",
                         "file_path": errors[0]["path"], "start_line": 0,
                         "description": "; ".join(
                             f"{e['path']}: {e['error']}" for e in errors)[:500],
                         "remediation": "Fix manifest syntax.",
                         "fingerprint": "GV-LICENSE-000"})
    return {"status": status, "reason": reason, "findings": findings,
            "components": components, "project_licenses": licenses,
            "sbom": build_sbom(components, licenses)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", default="")
    ap.add_argument("--sbom-out", default="")
    args = ap.parse_args(argv)
    result = run(args.root)
    if args.sbom_out:
        Path(args.sbom_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.sbom_out).write_text(
            json.dumps(result["sbom"], indent=2), encoding="utf-8")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2),
                                  encoding="utf-8")
    print(f"{result['status']}: {result['reason']} "
          f"(findings={len(result['findings'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
