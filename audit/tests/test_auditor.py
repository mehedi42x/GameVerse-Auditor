#!/usr/bin/env python3
"""Auditor self-test runner.

Discovers every test_*.py in this directory EXCEPT itself.
(The previous version ran unittest discover over the whole
directory, which re-imported this file and recursed forever.)
Run: python3 audit/tests/test_auditor.py
"""
import importlib.util
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_suite():
    suite = unittest.TestSuite()
    loader = unittest.TestLoader()
    for path in sorted(HERE.glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[path.stem] = module
        spec.loader.exec_module(module)
        suite.addTests(loader.loadTestsFromModule(module))
    return suite


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=1).run(load_suite())
    sys.exit(0 if result.wasSuccessful() else 1)
