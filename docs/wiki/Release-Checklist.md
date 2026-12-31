# Release Checklist

Use this checklist before publishing a v4 release.

## Required Checks

Run the default and full test routes:

```sh
python3 build.py test
python3 build.py test --full
```

Run package checks:

```sh
cargo package --manifest-path sedsnet_macros/Cargo.toml --no-verify
cargo package --no-verify
maturin build
```

Or run the crate release helper. It defaults to a dry-run and will not upload crates unless
`--publish` is passed:

```sh
python3 publish_crates.py
python3 publish_crates.py --publish
```

CI release jobs use:

```sh
python3 publish_crates.py
python3 publish_crates.py --skip-tests --skip-package --publish \
  --ignore-publish-errors
```

The first command runs the full test route and package dry-runs. Crate publishing and all wheel and
sdist jobs wait for those checks to pass. The publish job then reuses the helper without repeating
the completed tests and package checks. GitHub PyPI publication uses an explicit API token from
the `pypi` environment or repository secrets: `PYPI_API_TOKEN`, falling back to
`MATURIN_PYPI_TOKEN`. Without either token, the job reports a notice and succeeds without
downloading, pruning or uploading artifacts. It does not attempt an OIDC exchange. Built wheels
and the source distribution remain available as workflow artifacts. With a token, genuine upload
errors still fail the job; token authentication disables OIDC-backed attestations.

The same helper has explicit PyPI opt-ins:

```sh
python3 publish_crates.py --pypi
python3 publish_crates.py --publish-pypi
python3 publish_crates.py --skip-crates --publish-pypi
```

For local Linux wheel builds without depending on CI, use Docker:

```sh
python3 publish_crates.py --skip-crates --skip-tests --docker-wheels --docker-sdist
python3 publish_crates.py --skip-crates --skip-tests --docker-all-wheels --docker-sdist
python3 publish_crates.py --skip-crates --skip-tests --docker-wheels \
  --docker-target x86_64-unknown-linux-gnu \
  --docker-target aarch64-unknown-linux-gnu
```

The Docker path writes artifacts to `dist/` by default. Linux wheels use the maturin manylinux
image. Windows wheels default to `x86_64-pc-windows-msvc` and use `rust:bookworm` with LLVM/xwin
setup because the generic maturin image does not include the MSVC-compatible tools needed by
native C dependencies such as `zstd-sys`. macOS wheels use the same osxcross Docker images as
SmartCopy when those images are reachable. On a macOS host, the helper falls back to local maturin
macOS builds if the osxcross image cannot be pulled.

Before building or uploading PyPI artifacts, the helper removes older `sedsnet` wheel and sdist
versions from the selected artifact directory. The GitHub release workflow runs the same cleanup
after combining its platform artifacts, preventing old versions from producing skip-existing
warnings.

- `registry.gitlab.rylanswebsite.com/rylan-meilutis/macos-cargo-image/x86_64-apple-darwin:x86_64-apple-darwin`
- `registry.gitlab.rylanswebsite.com/rylan-meilutis/macos-cargo-image/aarch64-apple-darwin:aarch64-apple-darwin`

For PyPI uploads, set `MATURIN_PYPI_TOKEN` or use the ignored local release config. Install maturin
for builds and Twine for uploads if they are not already available:

```sh
python3 -m pip install maturin twine keyring
```

For local PyPI publishing without exporting the token every shell session, run:

```sh
python3 build.py maturin-login
```

That command validates the PyPI token and saves it in the OS credential store
(macOS Keychain, Windows Credential Locker, Secret Service or KWallet).
`.sedsnet-release.toml` contains only a fixed, non-secret reference. No token is
written there or passed on a command line. Plaintext/null/fallback backends are
refused; CI can still supply its token through the environment.

Existing plaintext config is migrated automatically: the secure-store write is
read back and verified before an atomic replacement removes the token from the
repo config. Migration failure stops publication; it does not use plaintext as
a fallback or create a backup of the secret. Unlock/configure the OS credential
store if necessary. The helper suppresses backend/parser exception details that
could echo credentials. Never run `keyring get` in a captured terminal/log.

`publish_crates.py --publish-pypi` reads the secure reference automatically. If no
environment token or saved credential exists, it starts the interactive login
flow before upload.
When `--wheel-out` already contains wheels or source distributions, `--publish-pypi` recursively
uploads every artifact found there instead of building only the local platform. Uploads fail if any
file already exists so a partial or duplicated release is visible; pass `--pypi-skip-existing`
explicitly only when intentionally retrying a release.

## CI Releases

Pushing a tag matching `v*` starts the GitHub release workflow:

- publishes `sedsnet_macros` and then `SEDSnet` to crates.io using `CARGO_REGISTRY_TOKEN`
- builds PyPI wheels for Linux, macOS, and Windows
- builds an sdist
- publishes Python artifacts when `PYPI_API_TOKEN` or `MATURIN_PYPI_TOKEN` is configured
- skips PyPI publication successfully when neither secret is configured

GitHub PyPI publishing uses token authentication; a PyPI trusted-publisher configuration is not
required by this workflow. Keep the token in GitHub secrets, never in the repository.

### Publishing ownership: GitHub publishes, GitLab verifies

The same `v*` tag reaches GitHub and GitLab (project 84). Only **GitHub** publishes automatically.
Both registries refuse duplicate files, but GitHub and GitLab build their wheels with different
toolchains and some platform tags differ (i686 is `manylinux_2_34` on GitHub and zig/2014 on
GitLab; the macOS cross wheels differ too). If both uploaded, one PyPI release could hold a mix of
wheels from two builders. So on GitLab:

- `release-guard` checks the tag (below).
- `release-verify` runs automatically. It polls crates.io's sparse index for `sedsnet_macros` and
  `SEDSnet`, and PyPI's JSON API for the sdist, for up to 2.5 hours
  (`publish_crates.py --verify-published`). It uploads nothing and uses no token. It fails if
  GitHub did not publish.
- `cargo-release` and `pypi-release` are **manual fallbacks**, available only on protected tags,
  for when GitHub cannot publish:
  - crates already in the index are skipped (`publish_crates.py` checks the sparse index and treats
    "already exists" as published);
  - PyPI uploads only when PyPI has no file for the version (`--pypi-only-if-absent`). If PyPI
    cannot be read, it refuses instead of uploading blind.

The GitLab wheel jobs still build on tags, as fallback artifacts. Retrying a GitHub upload is safe:
crates are skipped when already indexed, and the PyPI action uses `skip-existing`.

The GitLab CI also builds:

- Linux wheels and sdist inside Docker images;
- Windows `win_amd64` cross wheels in Docker by default;
- macOS cross wheels in Docker by default, using the SmartCopy osxcross images.

### Protected release refs

Each release workflow refuses to publish unless:

- the tag is `v<Cargo.toml version>`;
- its commit is on `origin/main` (checked after fetching, with `git merge-base --is-ancestor`);
- the run comes from a protected ref:
  - GitHub: a tag push with `github.ref_protected` true, or a `workflow_dispatch` from `main` with
    a `tag` input;
  - GitLab: `CI_COMMIT_REF_PROTECTED` true.

The check is `scripts/release_guard.py`. On GitHub, `cargo-release` runs in the `release`
environment and `pypi-release` in `pypi`; both need the `guard` job.
The guard exports the commit it checked (`needs.guard.outputs.commit`), and every later job
depends on `guard` and checks out that commit, not the tag name. A tag moved or recreated after
the guard ran is therefore never built or published by that run. GitLab pipelines already run on
the fixed `CI_COMMIT_SHA`.

GitLab already protects `v*` tags (Maintainer), and its tokens are protected variables. On GitHub,
`main` has the "Protect main" ruleset, `v*` tags have the "Release tags" ruleset, and the
`release` and `pypi` environments have custom deployment policies. Without the tag ruleset a tag
push is refused (`github.ref_protected` is false). To recreate these settings (this only adds
settings):

```sh
R=Rylan-Meilutis/SEDSnet
cat > /tmp/sedsnet-release-tags.json <<'JSON'
{"name": "Release tags", "target": "tag", "enforcement": "active",
 "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
 "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}, {"type": "non_fast_forward"}],
 "bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]}
JSON
gh api -X POST "repos/$R/rulesets" --input /tmp/sedsnet-release-tags.json

# Environments: deploy only from v* tags and main (for workflow_dispatch).
for env in release pypi; do
  gh api -X PUT "repos/$R/environments/$env" \
    -F 'deployment_branch_policy[protected_branches]=false' \
    -F 'deployment_branch_policy[custom_branch_policies]=true'
  gh api -X POST "repos/$R/environments/$env/deployment-branch-policies" -f name='v*' -f type=tag
  gh api -X POST "repos/$R/environments/$env/deployment-branch-policies" -f name=main -f type=branch
done
gh api "repos/$R/rulesets" --jq '.[] | {id, name, target}'
```

The `PUT` on `pypi` keeps its `PYPI_API_TOKEN` secret and only sets the branch policy. To limit
`CARGO_REGISTRY_TOKEN` to the guarded job as well, set it again as an environment secret,
`gh secret set CARGO_REGISTRY_TOKEN --env release -R "$R"`, then
`gh secret delete CARGO_REGISTRY_TOKEN -R "$R"`.

Re-run a release with `gh workflow run release.yml -R "$R" --ref main -f tag=v7.0.2`.

If the macOS cross images are unavailable to a GitLab instance, disable the `macos-cross-wheels`
job or replace `MACOS_IMAGE` with an equivalent osxcross image.

`SEDSnet` depends on `sedsnet_macros` through a versioned path dependency. Publish order matters:

1. Publish `sedsnet_macros`.
2. Wait for crates.io to index it.
3. Package and publish `SEDSnet`.

The main crate package check fails with `no matching package named sedsnet_macros found` until the
macro crate is published and indexed.

## Documentation

Crates.io uses the top-level `README.md`. Keep it accurate and include links to:

- docs.rs API documentation
- the project wiki or `docs/wiki/Home.md`
- `CHANGELOG.md`

For each release, add an entry to `CHANGELOG.md`, update the README's **Recent changelog
milestones**, and update `docs/wiki/Changelogs.md` and any affected usage/reference pages.
Keep the README introduction version-independent: do not add a “Current stable release”
paragraph. Release versions belong in the changelog, milestones, and pinned build examples.
Verify pinned CMake examples in README, Build-and-Configure, and Usage-C-Cpp together.
Run `python3 -m unittest discover -s tests -p test_ci_release_contracts.py` to check these
release-documentation requirements.

The wiki source lives in `docs/wiki`. If external wiki repos are used, sync with:

```sh
python3 docs/sync_wiki.py
```

## Version Metadata

For every main-crate release, update or verify these files together:

- `Cargo.toml`
- `README.md`
- `CHANGELOG.md`
- `docs/wiki/Changelogs.md`

Update `sedsnet_macros/Cargo.toml` only when the macro crate itself changed and needs a new published
version. The main crate can continue depending on an already-published macro-crate version.

`pyproject.toml` declares `dynamic = ["version"]`; maturin and the release script read the Python
package version from the root Cargo package version.

## Verify publication

A green workflow is not proof that packages were uploaded: upload jobs can tolerate
errors. Check the exact version on crates.io and PyPI and inspect upload logs before
announcing publication. If an upload failed, correct authentication or publisher settings
and retry the missing artifacts; do not move an existing release tag.

## Final Sanity

Before tagging:

```sh
git diff --check
git status --short
```

The working tree should be clean after the release commit.
