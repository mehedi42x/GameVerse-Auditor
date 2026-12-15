#!/usr/bin/env python3
"""Simple timing benchmark for auditor scripts. Stdlib only.

Times the built-in scanner (audit-source.py scan_builtin) and the
SBOM/license inventory over a source tree, N iterations each, and
prints/writes JSON {root, iterations, results: {name: {min_ms,
median_ms, max_ms, findings/components}}}. This measures auditor
throughput on this machine only; it is not a game FPS/performance test.

Usage: python3 audit/scripts/benchmark.py --root audit/tests/projects/clean
       [--iterations 5] [--out benchmark.json]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import statistics
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def time_call(fn, iterations):
    samples, result = [], None
    for _ in range(max(1, iterations)):
        start = time.perf_counter()
        result = fn()
        samples.append((time.perf_counter() - start) * 1000)
    return {"min_ms": round(min(samples), 3),
            "median_ms": round(statistics.median(samples), 3),
            "max_ms": round(max(samples), 3)}, result


def run_benchmark(root, iterations=5):
    audit = _load("audit_source_bench", "audit-source.py")
    sbom = _load("sbom_license_bench", "sbom-license.py")
    scan_timing, findings = time_call(lambda: audit.scan_builtin(root),
                                      iterations)
    sbom_timing, sbom_result = time_call(lambda: sbom.run(root), iterations)
    return {"root": str(root), "iterations": max(1, iterations),
            "results": {
                "scan_builtin": {**scan_timing,
                                 "findings": len(findings)},
                "sbom_license": {**sbom_timing,
                                 "components":
                                     len(sbom_result["components"])}}}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--iterations", type=int, default=5)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)
    result = run_benchmark(args.root, args.iterations)
    text = json.dumps(result, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
