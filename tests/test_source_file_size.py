"""Keep source files small enough to browse: split modules instead of growing them."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
MAX_LINES = 1500
SOURCE_SUFFIXES = {".rs", ".py", ".pyi", ".c", ".h", ".cpp", ".hpp"}
SKIPPED_DIRS = {".git", "target", "dist", "build", "venv", ".venv", "__pycache__", "node_modules"}

# Files that stay whole on purpose. Keep this list short and give each a reason.
ALLOWED_LARGE = {
    # Standalone build/release entry points are kept as single scripts.
    "build.py",
    "publish_crates.py",
    # Standalone schema editor tool; shipped and run as one script.
    "telemetry_config_editor.py",
    # The public C header is the C ABI contract consumed as one file.
    "C-Headers/sedsnet.h",
    # Vendored upstream source (vendor/pq/README.md); never edited here.
    "vendor/pq/mldsa-native/src/sign.c",
}


def source_files():
    stack = [ROOT]
    while stack:
        directory = stack.pop()
        for path in directory.iterdir():
            if path.is_dir():
                if path.name not in SKIPPED_DIRS and not path.is_symlink():
                    stack.append(path)
            elif path.suffix in SOURCE_SUFFIXES:
                yield path


class SourceFileSizeTests(unittest.TestCase):
    def test_source_files_stay_under_the_line_cap(self):
        oversized = []
        for path in source_files():
            relative = path.relative_to(ROOT).as_posix()
            if relative in ALLOWED_LARGE:
                continue
            with path.open(encoding="utf-8", errors="replace") as handle:
                lines = sum(1 for _ in handle)
            if lines > MAX_LINES:
                oversized.append(f"{relative} ({lines} lines)")
        self.assertEqual(
            oversized,
            [],
            f"Split these files into focused modules (cap {MAX_LINES} lines): {oversized}",
        )

    def test_allowlist_entries_exist(self):
        for relative in ALLOWED_LARGE:
            with self.subTest(file=relative):
                self.assertTrue((ROOT / relative).is_file())


if __name__ == "__main__":
    unittest.main()
