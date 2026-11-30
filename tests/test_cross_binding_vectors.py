"""Python leg of the Rust/C/Python cross-binding wire vectors.

tests/cross_binding_vectors.rs (Rust) and c-system-test/src/cross_binding_test.c
(C) check the same file. The node runs in a fresh interpreter because packet
nonces and discovery stamps depend on what the process sent before.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import unittest

try:
    import sedsnet  # noqa: F401
except Exception as exc:  # pragma: no cover - environment dependent
    IMPORT_ERROR = exc
else:
    IMPORT_ERROR = None

ROOT = pathlib.Path(__file__).resolve().parents[1]


@unittest.skipIf(IMPORT_ERROR is not None, f"sedsnet binding unavailable: {IMPORT_ERROR}")
class CrossBindingVectorTests(unittest.TestCase):
    def test_python_matches_shared_rust_and_c_wire_vectors(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "tests" / "cross_binding" / "python_node.py"),
             str(ROOT / "tests" / "fixtures" / "cross_binding_vectors.txt")],
            cwd=ROOT, env=os.environ.copy(), capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("python cross-binding: ok", result.stdout)


if __name__ == "__main__":
    unittest.main()
