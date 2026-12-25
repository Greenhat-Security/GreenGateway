# Releasing GreenGateway

GreenGateway publishes tagged releases. Version 2.0 is a release candidate. This
checklist keeps release tags, container images, changelog entries, and release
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

New trusted candidates publish GitHub artifact attestations from
`Greenhat-Security/GreenGateway/.github/workflows/publish-image.yml`. The index
has a SLSA v1 build-provenance attestation and an SPDX 2.3 SBOM attestation in
GHCR. The exact downloadable `sbom.spdx.json` bytes have their own build-provenance
attestation in GitHub. The independent `Verify candidate provenance and SBOM`
job must verify all three before promotion. A signing-step success is insufficient.

This is an attributable build/evidence contract, not a claim of a particular SLSA
level or complete language inventory. The SBOM describes the final Linux amd64
filesystem, including OS and discoverable application packages. Rust dependencies
and embedded UI code may not be individually discoverable; keep the source audits.
The OCI index digest is the attested/promoted subject. `subjects.json` separately
records its runtime manifest and configuration digests. Existing BuildKit
`unknown/unknown` evidence manifests are not runnable platforms and remain intact.

Use the exact GitHub CLI version in `build-tools.json` (currently 2.100.0), obtained
from its official release with the platform archive checksum verified. Obtain the
expected source SHA/ref from your reviewed release record, not from an unverified
attestation. Resolve an approved tag once, then use the digest for every step:

```sh
docker buildx imagetools inspect ghcr.io/greenhat-security/greengateway:<approved-tag>
gh run download <trusted-run-id> --repo Greenhat-Security/GreenGateway \
  --name image-evidence-<source-sha> --dir /absolute/path/to/evidence
python scripts/image_evidence.py verify --repository Greenhat-Security/GreenGateway \
  --digest sha256:<resolved-index-digest> --sha <reviewed-source-sha> \
  --ref refs/heads/main --evidence /absolute/path/to/evidence \
  --output /absolute/path/to/verification --gh /absolute/path/to/gh
```

For a version release use the exact `refs/tags/vMAJOR.MINOR.PATCH` source ref, or
`refs/tags/vMAJOR.MINOR.PATCH-rc.N` for a release candidate.
Use an authenticated GitHub CLI and GHCR read login where required. The verifier
fetches image attestations from GHCR and the file attestation from GitHub, checks
signature/trust, hosted-runner identity, exact repository/reusable workflow,
signer/source commit and source ref, and validates the exact subject digest.
It also compares the image's signed SPDX predicate to the downloaded document,
then verifies the document's byte digest through its own signed provenance.
A missing, substituted, malformed or incorrectly signed item fails closed.

CI artifacts `image-evidence-<SHA>` and `image-verification-<SHA>` retain the SBOM,
original OCI index bytes, signature bundles, subject mapping and verification
results for 90 days. Archive them with the release for longer retention. The
registry referrers remain attached to the content digest when promotion assigns
stable tags; promotion neither rebuilds nor rewrites the index. Mirroring to a
different registry must copy OCI referrers as well as image content and be verified
again. A verified provenance/SBOM does not override a failed vulnerability scan.

### Offline verification

On a trusted online machine, download the evidence artifact above and obtain
current trust roots independently from the artifact producer:

```sh
gh attestation trusted-root > trusted_root.jsonl
```

Transfer the verified GitHub CLI binary, Python and these scripts, the evidence
directory, and the separately trusted roots into the offline environment. Run the
same verification command with both `--gh /absolute/path/to/gh` and
`--trusted-root /absolute/path/to/trusted_root.jsonl`. In this mode the verifier
hashes the original `image-index.oci.json` bytes against the expected index digest,
then verifies all three local bundles without accessing the registry or API.
The SBOM byte attestation is still mandatory. Do not regenerate/reformat the index
or SBOM files: their exact bytes are subjects. This verifies the index and evidence;
validate any separately transported image layers against the index/manifests with
your OCI tooling before execution.

Refresh trusted roots whenever importing newly signed material. Offline checks
cannot discover revocations or new vulnerability advisories since the last trusted
update. See [GitHub's offline verification procedure](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)
and [artifact attestation reference](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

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
