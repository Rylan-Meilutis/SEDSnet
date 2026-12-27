import unittest
import tomllib
import contextlib
import io
import sys
from unittest import mock
import publish_crates
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]


class CiReleaseContracts(unittest.TestCase):
    def test_documented_release_matches_package_version(self) -> None:
        manifest = tomllib.loads((REPO_ROOT / "Cargo.toml").read_text())
        version = manifest["package"]["version"]
        readme = (REPO_ROOT / "README.md").read_text()
        self.assertNotIn("Current stable release:", readme)
        milestones = readme.split("## Recent changelog milestones", 1)[1]
        self.assertIn(f"### Version {version} highlights", milestones)
        changelog = (REPO_ROOT / "CHANGELOG.md").read_text()
        self.assertIn(f"## {version}\n", changelog)
        wiki = (REPO_ROOT / "docs/wiki/Changelogs.md").read_text()
        self.assertIn(f"## Version {version} highlights", wiki)
        for name in ("README.md", "docs/wiki/Build-and-Configure.md", "docs/wiki/Usage-C-Cpp.md"):
            with self.subTest(document=name):
                self.assertIn("GIT_TAG main", (REPO_ROOT / name).read_text())

    def test_github_ci_uses_publish_script_as_release_gate(self) -> None:
        workflow = (REPO_ROOT / ".github/workflows/ci.yaml").read_text(
            encoding="utf-8"
        )
        self.assertIn("python3 publish_crates.py", workflow)

    def test_full_qualification_installs_and_checks_cmake_ninja_and_i686_toolchain(self) -> None:
        for path in (".github/workflows/ci.yaml", ".github/workflows/release.yml", ".gitlab-ci.yml"):
            with self.subTest(workflow=path):
                workflow = (REPO_ROOT / path).read_text()
                install = next(line for line in workflow.splitlines()
                               if 'apt-get install' in line and 'gcc-arm-none-eabi' in line)
                for package in ('gcc-multilib', 'cmake', 'ninja-build'):
                    self.assertIn(package, install.split())
                before_full_gate = workflow.split('python3 publish_crates.py', 1)[0]
                for preflight in ('command -v cmake', 'command -v ninja', 'cmake --version', 'ninja --version'):
                    self.assertIn(preflight, before_full_gate)


    def test_ci_checks_rust_formatting_before_the_release_gate(self) -> None:
        for path in (".github/workflows/ci.yaml", ".github/workflows/release.yml", ".gitlab-ci.yml"):
            with self.subTest(workflow=path):
                workflow = (REPO_ROOT / path).read_text(encoding="utf-8")
                before_full_gate = workflow.split("python3 publish_crates.py", 1)[0]
                self.assertIn("cargo fmt --all --check", before_full_gate)
                for tool in ("mcu-icount", "mcu-icount-batch"):
                    self.assertIn(
                        f"cargo fmt --check --manifest-path tools/{tool}/Cargo.toml",
                        before_full_gate,
                    )

    def test_release_gate_checks_experimental_storage(self) -> None:
        for quick in (False, True):
            with self.subTest(quick=quick), mock.patch.object(sys, 'argv',
                 ['publish_crates.py', '--skip-crates', *(['--quick-tests'] if quick else [])]), \
                 mock.patch.dict(publish_crates.os.environ, {}, clear=True), \
                 mock.patch.object(publish_crates, 'require_clean_tree'), \
                 mock.patch.object(publish_crates, 'run') as run, \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(publish_crates.main(), 0)
            run.assert_called_once_with(['python3', 'build.py', 'test', '--all',
                                         *([] if quick else ['--full'])])

    def test_publish_all_is_not_an_abbreviation_for_allow_dirty(self) -> None:
        for flag in ['--all', '--allow-d', '--docker-all']:
            with mock.patch.object(sys, 'argv', ['publish_crates.py', flag]), \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                publish_crates.parse_args()
        with mock.patch.object(sys, 'argv', ['publish_crates.py', '--allow-dirty']):
            self.assertTrue(publish_crates.parse_args().allow_dirty)
        with mock.patch.object(sys, 'argv', ['publish_crates.py', '--docker-all-wheels']):
            args = publish_crates.parse_args()
            self.assertTrue(args.docker_all_wheels)
            self.assertFalse(args.allow_dirty)

    def test_release_upload_is_safe_to_retry_after_manual_publication(self) -> None:
        workflow = (REPO_ROOT / ".github/workflows/release.yml").read_text()
        self.assertEqual(workflow.count("skip-existing: true"), 1)

    def test_gitlab_tags_run_the_same_publish_gate(self) -> None:
        workflow = (REPO_ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        self.assertIn("$CI_COMMIT_TAG =~ /^v/", workflow)
        self.assertIn("python3 publish_crates.py", workflow)
        self.assertNotIn("python3 -m twine upload", workflow)


if __name__ == "__main__":
    unittest.main()
