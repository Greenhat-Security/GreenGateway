# Releasing GreenGateway

GreenGateway publishes tagged releases. This checklist keeps release tags, container images, changelog entries, and release
notes aligned.

## Versioning

GreenGateway uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Release git tags must use the form `vMAJOR.MINOR.PATCH`, such as `v0.1.0`.

A release candidate uses `vMAJOR.MINOR.PATCH-rc.N`, such as `v2.0.0-rc.1`, with
`N` counting from 1. It goes through the same checks and publishes an image under
its own version only. No other pre-release form can publish an image. If a
candidate needs a fix, release the next one; never move its tag.

Patch bumps are reserved for backward-compatible fixes, minor bumps add
backward-compatible functionality, and breaking changes require a major bump.
Call out every operator-visible compatibility change clearly in `CHANGELOG.md`
and the release notes.

Version-tagged container images are published to GHCR with both the git tag and
the bare version tag. For example, pushing `v0.1.0` publishes:

- `ghcr.io/<owner>/<repo>:v0.1.0`
- `ghcr.io/<owner>/<repo>:0.1.0`

A version-tag push does not update the GHCR `latest` image tag. A push to `main`
updates `latest` only after every CI check succeeds for that exact commit.
Promotion checks the source branch or tag immediately before publishing;
runs already superseded at that check remain unpromoted.

The `v`-prefixed tag mirrors the git tag, while the bare version is convenient
for consumers that expect container image tags without the prefix.

## Checked image publication

The `CI` workflow runs on pull requests, pushes to `main`, and version-tag
pushes. Pull requests build the image with read-only permissions and never
publish it. Push runs call `publish-image.yml` from the same commit to build a
candidate tagged `candidate-<commit>-<run-id>-<attempt>`. This staging tag is
not a release: failed or superseded runs can leave candidates behind.

The promotion job depends on the candidate and every validation job, including
secret scanning and all PostgreSQL/HA gates. Failure, cancellation, or a skipped
dependency blocks promotion. After those checks pass, promotion copies the
candidate's content-addressed digest to the commit and release tags without
rebuilding or resolving the staging tag. Promotions are serialized per source
ref, and a new push cancels the previous run for that ref. Cancellation and
the ref check reduce stale promotions, but GitHub refs and registry tags cannot
be updated atomically. A ref moving during publication can leave its image
alias on the previously checked commit until a later successful promotion.
Avoid force-moving release tags.
The run summary records the checked commit, published tags, and immutable
`ghcr.io/<owner>/<repo>@sha256:<digest>` reference; use that digest to pin a
deployment to exact image bytes.

Secret scanning now runs as the `gitleaks` job inside CI, preserving its branch
protection check name. When adding a CI validation job, add it to
`promote-image.needs`; the `image-publication` structural test rejects an
incomplete dependency list. Retry a failed run after addressing its cause;
failed validation jobs never authorize promotion.

The HA mixed-binary tripwire inspects the newest release tag on a different
commit. Tags naming the current candidate are excluded, including annotated
aliases. When that release supports PostgreSQL, the tripwire requires
`gateway/tests/ha/rolling-upgrade-pair.json` to pin its commit as the prepared
side, so the gate runs the released code beside a later build. Every commit after
a release fails the gate until the pair is re-pinned: do that in the first pull
request after the release, and merge it with a merge commit.

## Release Checklist

1. Ensure `main` is green in CI.
2. Update `CHANGELOG.md` by moving accumulated `[Unreleased]` entries into a new
   `## [X.Y.Z] - YYYY-MM-DD` section, then add a fresh `[Unreleased]` section at
   the top.
3. Set `version` in `gateway/Cargo.toml` and `Cargo.lock`, and the
   `gateway@<version>` records in `cargo-policy-exceptions.json` and
   `transport-ownership.json`, to the release's version. Commit it with the
   changelog update and land it on `main`.
   Set the image version in `docker-compose.quickstart.yml` too. The README's
   quick start cannot pull it until the release's image is published.
   Set the version in `npm/package.json` and, twice, in
   `npm/greengateway/package.json`. It is the release's version, or the next free
   one on npm when the packages had a fix of their own: the last number may be
   ahead of the release's. Packing fails when the versions don't fit.
   Name the release in the pages that say which one is newest: `README.md`,
   `docs/README.md`, `docs/whats-new.md`, `docs/compliance.md`, `docs/upgrade.md`,
   `docs/deployment/postgres.md` and `docs/deployment/upgrade-cluster.md`. Notes on
   what an older release does differently stay.
   In `docs/whats-new.md`, the list under "On `main`, not yet released" becomes the
   new release's own list.
4. Create and push the release tag from the release commit:

   ```sh
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

5. Confirm the `.github/workflows/ci.yml` (`CI`) run triggered by the tag passes
   every check and its `Promote checked image` job publishes `vX.Y.Z` and
   `X.Y.Z`. Verify the digest recorded in that job's summary.
6. Optionally create a GitHub Release. The GitHub CLI can use generated release
   notes as a starting point:

   ```sh
   gh release create vX.Y.Z --generate-notes
   ```

   Mark a release candidate as a pre-release, so it does not become the latest
   release. Review the generated notes and align the final release description with
   `CHANGELOG.md`.

7. Publishing the GitHub release runs `.github/workflows/publish-npm.yml`. It
   starts the quick start from the packed npm packages on the published image,
   then publishes `ai-gg` and `greengateway`, its second name. A release candidate
   gets the npm tag `next`, so `npx ai-gg` keeps running the stable release. Check
   that the run passes.

## Releasing the npm packages

`npx ai-gg` has its source in `npm/`. Each GitHub release whose tag starts with `v`
publishes it, as step 7 says.

To publish a fix to the packages without a gateway release, raise the last number
of the version in `npm/package.json` and, twice, in
`npm/greengateway/package.json`. Merge that, then run **Publish npm packages** from
the Actions tab, on `main`. npm never accepts the same version twice: the run skips
a version that is already on npm with the same contents, and fails when the
contents differ.

npm trusts this workflow, so no npm token is stored. An owner of both packages sets
that up once, with npm 11.15 or newer. npm drops the setting when nothing is
published within two days of it:

```sh
npm trust github ai-gg --repo Greenhat-Security/GreenGateway --file publish-npm.yml --env npm --allow-publish
npm trust github greengateway --repo Greenhat-Security/GreenGateway --file publish-npm.yml --env npm --allow-publish
```

The publishing job uses the GitHub environment `npm`. Limit that environment to the
branch `main` and to tags that match `v*` (**Settings**, **Environments**), so that
a workflow changed on another branch cannot publish.

## Inspecting the final-image scan

Before stable tags can move, `Scan immutable candidate` must pass for the exact
candidate digest. Inspect its `image-scan-<SHA>` artifact and job summary. The
index digest, each runtime manifest/configuration digest, source SHA, platform,
scanner version and database update time are recorded separately. A failed scan
leaves the candidate unpromoted; fixing source or the runtime base creates a new
candidate that must complete all checks again.

For a read-only rehearsal, install the exact Trivy version from
`build-tools.json`, verify its official release checksum, and run:

```sh
python scripts/scan_candidate_image.py --repository Greenhat-Security/GreenGateway \
  --digest sha256:<resolved-index-digest> --sha <40-character-source-commit> \
  --scanner /absolute/path/to/trivy --output /absolute/path/to/scan-evidence
```

The command accepts digests only and never publishes tags. Private images need
read-only GHCR login credentials; `GH_TOKEN`/`GITHUB_ACTOR` supply the registry
metadata lookup and Trivy uses Docker's credential configuration. Do not pass
credentials in command arguments. Exit status 1 means the candidate is not
qualified; inspect `decision.json` and raw platform reports. Missing evidence or
scanner/database errors are failures, not clean scans. Follow the narrowly scoped
[exception policy](deployment/dependency-controls.md#final-candidate-image-gate)
when a finding needs review. Keep Cargo/npm audits enabled for embedded components.


## Verifying image provenance and retrieving the SBOM

Moved to [Verify a gateway image](verify-an-image.md), which is for anyone who runs the image.

## Releasing ggctl

The operator CLI is versioned on its own, by `version` in `ggctl/Cargo.toml`,
and released with `ggctl-vMAJOR.MINOR.PATCH` tags. Those tags do not match the
`CI` workflow's `v*.*.*` trigger, so they publish no image, and a gateway `v`
tag publishes no ggctl. [docs/ggctl.md](ggctl.md#release-artifacts) lists the
artifacts and how operators verify them.

1. Land the version bump in `ggctl/Cargo.toml` and `Cargo.lock`, with its
   `CHANGELOG.md` entry, on `main`, and ensure `main` is green in CI.
2. Tag that commit and push the tag:

   ```sh
   git tag ggctl-vX.Y.Z <commit-on-main>
   git push origin ggctl-vX.Y.Z
   ```

3. `.github/workflows/release-ggctl.yml` (`Release ggctl`) refuses a tag that
   does not name the `ggctl/Cargo.toml` version or whose commit is not on
   `main`. It builds every target twice on its own platform and fails unless
   both builds package to the same bytes, attests each archive's SBOM and the
   build provenance of every archive, SBOM and `SHA256SUMS`, checks that every
   artifact has its checksum, SBOM and attestations, and verifies every
   attestation with the pinned GitHub CLI, constrained to this repository, this
   workflow at the tagged commit, the tag and a GitHub-hosted runner. Only then
   does it draft the GitHub release, marked as a prerelease while the major
   version is 0.
4. Review the draft: every target's archive and SBOM, `SHA256SUMS`, the bundles
   and `ggctl-X.Y.Z-release.json`. Publish it without marking it the latest
   release, so the repository's latest release stays the gateway's.

A failed run publishes nothing; re-run it after a transient runner failure.
Otherwise fix the cause on `main` and release a new patch version rather than
moving the tag: an attestation already made names the tagged commit and stays
valid for it. Pull requests that touch ggctl, the
shared library, the lockfile, the toolchain or the release scripts run the
same builds and the release check as a dry run with read-only permissions and
no secrets; its `ggctl-release-dry-run` artifact holds what a release would
publish, unsigned.
