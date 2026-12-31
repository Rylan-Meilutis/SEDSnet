"""Release guard and publish-ownership helpers, without contacting a registry."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import publish_crates
from scripts import release_guard

GIT_ENV = {"GIT_AUTHOR_NAME": "ci", "GIT_AUTHOR_EMAIL": "ci@example.invalid", "GIT_COMMITTER_NAME": "ci",
           "GIT_COMMITTER_EMAIL": "ci@example.invalid", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**os.environ, **GIT_ENV}).stdout.strip()


class ReleaseGuard(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        origin, work = base / "origin.git", base / "work"
        git(base, "init", "--bare", "-b", "main", str(origin))
        git(base, "clone", str(origin), str(work))
        (work / "Cargo.toml").write_text('[package]\nname = "sedsnet"\nversion = "7.0.2"\n')
        git(work, "add", "Cargo.toml")
        git(work, "commit", "-m", "7.0.2")
        git(work, "push", "origin", "HEAD:main")
        git(work, "tag", "v7.0.2")
        git(work, "checkout", "-b", "dev")
        git(work, "commit", "--allow-empty", "-m", "dev only")
        git(work, "push", "origin", "dev")
        git(work, "tag", "v7.0.2-dev")
        git(work, "update-ref", "-d", "refs/remotes/origin/main")
        self.work = work

    def tearDown(self):
        self.temp.cleanup()

    def guard(self, tag, env, gitlab=False):
        with mock.patch.object(release_guard, "REPO_ROOT", self.work), \
             mock.patch.object(release_guard, "cargo_version", return_value="7.0.2"), \
             mock.patch.dict(os.environ, GIT_ENV):
            return release_guard.guard(tag, gitlab=gitlab, env=env)

    def github(self, tag="v7.0.2", **changes):
        return {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": f"refs/tags/{tag}", "GITHUB_REF_PROTECTED": "true",
                **changes}

    def test_protected_tag_on_main_passes_on_both_providers(self):
        commit = git(self.work, "rev-parse", "v7.0.2^{commit}")
        self.assertEqual(self.guard("v7.0.2", self.github()), commit)
        self.assertEqual(self.guard("v7.0.2", self.github(GITHUB_EVENT_NAME="workflow_dispatch",
                                                          GITHUB_REF="refs/heads/main")), commit)
        self.assertEqual(self.guard("v7.0.2", {"CI_COMMIT_TAG": "v7.0.2", "CI_COMMIT_REF_PROTECTED": "true"},
                                    gitlab=True), commit)

    def test_refusals(self):
        cases = [
            ("v7.0.2", self.github(GITHUB_REF_PROTECTED="false"), False, "not a protected ref"),
            ("v7.0.2", self.github(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/dev"), False,
             "from main"),
            ("v7.0.2", self.github(GITHUB_EVENT_NAME="pull_request"), False, "only from a tag push"),
            ("v7.0.2", {"CI_COMMIT_TAG": "v7.0.2", "CI_COMMIT_REF_PROTECTED": "false"}, True, "not protected"),
            ("v7.0.1", self.github("v7.0.1"), False, "does not match Cargo.toml"),
        ]
        for tag, env, gitlab, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(release_guard.GuardError, message):
                self.guard(tag, env, gitlab)

    def test_tag_off_main_is_refused(self):
        with mock.patch.object(release_guard, "REPO_ROOT", self.work), \
             mock.patch.object(release_guard, "cargo_version", return_value="7.0.2-dev"), \
             mock.patch.dict(os.environ, GIT_ENV), self.assertRaisesRegex(release_guard.GuardError, "not on origin/main"):
            release_guard.guard("v7.0.2-dev", env=self.github("v7.0.2-dev"))

    def test_repository_version_tag_shape(self):
        self.assertRegex(release_guard.cargo_version(), r"^\d+\.\d+\.\d+")


class PublishOwnership(unittest.TestCase):
    CRATES = [("sedsnet_macros", "2.2.0"), ("sedsnet", "7.0.2")]

    def test_verify_published_needs_every_crate_and_an_sdist(self):
        cases = [({"sedsnet_macros": True, "sedsnet": True}, ["sedsnet-7.0.2.tar.gz", "x.whl"], True),
                 ({"sedsnet_macros": True, "sedsnet": False}, ["sedsnet-7.0.2.tar.gz"], False),
                 ({"sedsnet_macros": True, "sedsnet": True}, ["x.whl"], False),
                 ({"sedsnet_macros": True, "sedsnet": True}, [], False),
                 ({"sedsnet_macros": True, "sedsnet": True}, None, False)]
        for crates, files, expected in cases:
            with self.subTest(crates=crates, files=files), \
                 mock.patch.object(publish_crates, "crate_version_exists", side_effect=lambda n, v: crates[n]), \
                 mock.patch.object(publish_crates, "pypi_version_files", return_value=files), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(publish_crates.verify_published(self.CRATES, "sedsnet", "7.0.2",
                                                                 timeout_s=0, interval_s=1), expected)

    def test_verify_polls_until_github_has_published(self):
        files = iter([[], [], ["sedsnet-7.0.2.tar.gz"]])
        with mock.patch.object(publish_crates, "crate_version_exists", return_value=True), \
             mock.patch.object(publish_crates, "pypi_version_files", side_effect=lambda *a: next(files)), \
             mock.patch.object(publish_crates.time, "sleep") as sleep, contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(publish_crates.verify_published(self.CRATES, "sedsnet", "7.0.2",
                                                            timeout_s=3600, interval_s=120))
        self.assertEqual(sleep.call_count, 2)

    def test_verify_mode_uploads_nothing(self):
        with mock.patch.object(sys, "argv", ["publish_crates.py", "--verify-published"]), \
             mock.patch.object(publish_crates, "verify_published", return_value=False) as verify, \
             mock.patch.object(publish_crates, "run") as run, \
             mock.patch.object(publish_crates, "run_optional") as run_optional, \
             mock.patch.object(publish_crates, "require_clean_tree") as clean, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(publish_crates.main(), 1)
        verify.assert_called_once()
        run.assert_not_called()
        run_optional.assert_not_called()
        clean.assert_not_called()

    def test_pypi_only_if_absent_never_adds_to_an_existing_release(self):
        argv = ["publish_crates.py", "--skip-crates", "--skip-tests", "--publish-pypi", "--pypi-only-if-absent",
                "--allow-dirty", "--wheel-out", "dist-fixture"]
        for files, outcome in [(["sedsnet-7.0.2.tar.gz"], 0), (None, SystemExit)]:
            with self.subTest(files=files), mock.patch.object(sys, "argv", argv), \
                 mock.patch.dict(os.environ, {"MATURIN_PYPI_TOKEN": "fixture-not-a-secret"}), \
                 mock.patch.object(publish_crates, "pypi_version_files", return_value=files), \
                 mock.patch.object(publish_crates, "twine_upload") as upload, \
                 contextlib.redirect_stdout(io.StringIO()):
                if outcome is SystemExit:
                    with self.assertRaises(SystemExit):
                        publish_crates.main()
                else:
                    self.assertEqual(publish_crates.main(), 0)
                upload.assert_not_called()


if __name__ == "__main__":
    unittest.main()
