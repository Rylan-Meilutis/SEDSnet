#!/usr/bin/env python3
"""Refuse a CI release unless it comes from a protected ref and the tag's
commit is on the protected release branch (origin/main).

GitHub (`.github/workflows/release.yml`, job `guard`):
    python3 scripts/release_guard.py --tag "$RELEASE_TAG"
    uses GITHUB_EVENT_NAME, GITHUB_REF and GITHUB_REF_PROTECTED.
GitLab (`.gitlab-ci.yml`, job `release-guard`):
    python3 scripts/release_guard.py --tag "$CI_COMMIT_TAG" --gitlab
    uses CI_COMMIT_REF_PROTECTED.

The tag must also be `v<Cargo.toml version>`, the version publish_crates.py
publishes. Reads no secret.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tomllib

REPO_ROOT = Path(__file__).resolve().parents[1]
RELEASE_BRANCH = "main"


class GuardError(RuntimeError):
    pass


def git(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=check)


def cargo_version(root: Path = REPO_ROOT) -> str:
    return str(tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"])


def check_ref(tag: str, gitlab: bool, env: dict[str, str]) -> None:
    if gitlab:
        if env.get("CI_COMMIT_TAG") != tag:
            raise GuardError(f"GitLab pipeline is not for tag {tag!r}")
        if env.get("CI_COMMIT_REF_PROTECTED", "").lower() != "true":
            raise GuardError(f"Tag {tag} is not protected on GitLab (protect v* tags)")
        return
    event, ref = env.get("GITHUB_EVENT_NAME", ""), env.get("GITHUB_REF", "")
    if event == "push":
        if ref != f"refs/tags/{tag}":
            raise GuardError(f"Tag push for {tag} arrived with ref {ref!r}")
    elif event == "workflow_dispatch":
        if ref != f"refs/heads/{RELEASE_BRANCH}":
            raise GuardError(f"Run the release workflow from {RELEASE_BRANCH}, not {ref!r}")
    else:
        raise GuardError(f"Releases run only from a tag push or workflow_dispatch, not {event!r}")
    if env.get("GITHUB_REF_PROTECTED", "").lower() != "true":
        raise GuardError(f"{ref} is not a protected ref (GITHUB_REF_PROTECTED is not true); add the release "
                         "tag ruleset from docs/wiki/Release-Checklist.md")


def guard(tag: str, *, gitlab: bool = False, env: dict[str, str] | None = None) -> str:
    env = dict(os.environ if env is None else env)
    expected = f"v{cargo_version()}"
    if tag != expected:
        raise GuardError(f"Tag {tag!r} does not match Cargo.toml; expected {expected}")
    check_ref(tag, gitlab, env)
    found = git("rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}", check=False)
    if found.returncode:
        raise GuardError(f"Tag {tag} is not in this checkout")
    commit = found.stdout.strip()
    fetched = git("fetch", "--quiet", "--no-tags", "origin",
                  f"+refs/heads/{RELEASE_BRANCH}:refs/remotes/origin/{RELEASE_BRANCH}", check=False)
    if fetched.returncode:
        raise GuardError(f"Could not fetch origin/{RELEASE_BRANCH}: {fetched.stderr.strip()}")
    if git("merge-base", "--is-ancestor", commit, f"refs/remotes/origin/{RELEASE_BRANCH}", check=False).returncode:
        raise GuardError(f"Tag {tag} ({commit}) is not on origin/{RELEASE_BRANCH}; release tags must be on "
                         f"the protected {RELEASE_BRANCH} branch")
    return commit


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", required=True)
    parser.add_argument("--gitlab", action="store_true", help="Use GitLab's protected-ref variables")
    args = parser.parse_args()
    try:
        commit = guard(args.tag, gitlab=args.gitlab)
    except GuardError as error:
        print(f"error: release refused: {error}", file=sys.stderr)
        return 1
    print(f"Release {args.tag} is {commit} on origin/{RELEASE_BRANCH}, from a protected ref.")
    output = os.environ.get("GITHUB_OUTPUT", "").strip()
    if output:
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"guarded=true\ncommit={commit}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
