# Dependency controls

External Actions use full commit SHAs, and production Docker, Kubernetes, HA
Compose and CI service images use registry-resolved manifest digests. Preserve
the tag comments when updating action pins. Dependabot opens weekly update PRs
for Actions, Cargo, npm and the Dockerfile; deployment image updates are reviewed
alongside the release they consume. CI rejects missing pins.

Digest pinning fixes artifact identity; it does not certify the contents. The
Kubernetes examples now use the promoted September audit remediation image at
revision `878e6c904da65683ca72d312a529ad79984a6978`. Its immutable digest,
published platform and local verification evidence are recorded in
[`deploy/kubernetes/README.md`](../../deploy/kubernetes/README.md).
For each release, wait for successful CI and promotion, verify its revision and
digest, then update deployment references before rollout. Never substitute a
build candidate or invent a digest.

Both npm lockfiles have a high-severity audit gate. Pull requests also run GitHub
dependency review, rejecting newly introduced advisories at moderate severity
or higher. Review open Dependabot alerts before release as well: dependency
review evaluates changes, and GitHub's advisory catalog can differ from RustSec.
Cargo audit denies warnings, including yanked dependencies. Advisory exceptions
are listed by ID in `.cargo/audit.toml`, which `cargo audit` reads, and each one
is recorded below. An exception needs a tracked owner, dependency chain,
exposure analysis, removal condition and expiry, reviewed in the same PR as the
exception. cargo-audit cannot expire an ignore, so the date is a review date
that maintainers check by hand; it is not enforced by CI.

### Advisory exceptions

One is in force, approved by the repository owner on 2026-12-22 for 30 days:
[CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838)
in `libc6` 2.41-12+deb13u6, expiring 2027-01-21. In the CP1255 character set,
`wcrtomb` and `wcsrtombs` can overflow a buffer sized from `MB_CUR_MAX`. The
scan rates it high; Debian marks it `no-dsa` (minor issue) for trixie and lists
no fixed version. Exploitation needs a process running in a CP1255 locale. In a
Linux release build of the gateway, the imported symbols include no function
that sets a locale and neither affected function, so the process stays in the C
locale. The pull-request preview scan ignores exceptions, so `Build image` stays
red on this finding; only the release scan on `main` honours it.

**Remove or renew the entry before 2027-01-21.** An expired exception fails
validation of the whole policy file, so every release and preview scan would
fail from then on. Remove it sooner if the runtime base gains a fixed `libc6`:
the entry matches only 2.41-12+deb13u6.

## September 2026 audit reconciliation

The supplied external report used an older snapshot and contains configuration
names and dependency claims that do not match the current tree. In particular:

- [RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429.html)
  concerns `glib`; [RUSTSEC-2025-0057](https://rustsec.org/advisories/RUSTSEC-2025-0057.html)
  concerns unmaintained `fxhash`. Neither package occurs in this Cargo.lock and
  neither advisory is suppressed by current CI. They are not open application
  vulnerabilities in this dependency graph.
- `chacha20` 0.10.0 was yanked. The lockfile now selects compatible 0.10.2, and
  `cargo audit --deny warnings` passes with no exceptions. Yanked status alone
  is not a CVE.
- [GHSA-h395-gr6q-cpjc](https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-h395-gr6q-cpjc)
  affected the runtime `jsonwebtoken` dependency. Its minimum version is now
  11.0.0, well past the first patched release (10.3.0), and Cargo.lock now
  selects 11.1.0. JWT validation uses the AWS-LC backend already present in
  the TLS stack. Publish and verify a new image before updating deployment
  digests; a previous image retains its original dependencies.
- The npm gates and the nightly fixture/HTTP buffering fixes are included in
  the preceding production-readiness change. The five release benchmarks passed
  locally without increasing budgets; production load validation is separate.
- `GG_ADMIN_API` is not a supported setting here. Kubernetes management isolation
  uses the actual `ADMIN_LISTEN_ADDR` split-listener setting.

Run `python3 scripts/check-supply-chain.py` and `cargo audit --deny warnings`
when updating inputs. Use `docker buildx imagetools inspect IMAGE:TAG` to resolve
the multi-platform manifest digest, then inspect the selected artifact before
changing a production reference.

## Executable build-tool contract

`build-tools.json` is the reviewed version inventory. The native
`rust-toolchain.toml`, `.node-version`, `.npm-version`, both npm engine fields,
and the Dockerfile must agree with it. `scripts/build_tools.py check` rejects
missing declarations, version drift, unpinned installs and implicit npx downloads.
CI uses the shared `.github/actions/build-tools` action before any build.

The production/default compiler is Rust 1.100.1, matching the reviewed
Docker image update.
The required `production-compiler` job checks all targets with that compiler;
ordinary CI uses the previously passing Rust 1.98.1. As with the 1.98.0 image
update, the CI compiler does not follow the production image: moving it changes
the enforced lint set and the microbenchmark compiler, so it is reviewed
separately. Coverage remains on nightly-2026-09-01 with cargo-llvm-cov 0.9.0
and unchanged floors. Its dated compiler is deliberate, not an invitation to
follow nightly updates.
Node 26.14.0 and bundled npm 11.21.3 match the current pinned Node image.
Gateway builds verify the actual Node/npm executable versions before installing
UI dependencies, and Docker additionally checks its actual Rust version.
Cargo builds use the existing lockfile without resolution updates.

The September dependency refresh migrates gateway HMAC-SHA256 to hmac 0.13
and sha2 0.11 together. Existing signing-vector tests verify the serialized
signatures remain compatible. Axum 0.8.9 still owns tungstenite 0.29 client
sockets while the upstream connector uses 0.30. The explicit
`axum-tungstenite` alias preserves typed downstream error classification;
tests check close, capacity, protocol and internal-error outcomes. Exact
duplicate versions and parent chains are recorded in the Cargo policy with
maintainer ownership and a 2027-02-22 expiry. Remove the old transport group
when Axum converges; no license or advisory allowances are added.

jsonschema 0.65.0 is built without default features (so no HTTP or file
reference resolution) and with exactly `arbitrary-precision` and `idna`. Keep
both. 0.65.0 is the first release that builds with serde_json 1.0.155 or later
under `arbitrary-precision`, and serde_json 1.0.157 is the first release
without RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659.
`arbitrary-precision` matches the workspace's `serde_json`
`arbitrary_precision`: without it jsonschema cannot compare a number that does
not fit a `u64`, `i64` or `f64` exactly, and releases before 0.60.1 panicked on
one, for example under `type: integer`. Without `idna`, `idn-email` and
`idn-hostname` silently become unknown formats that accept anything. Exact
comparison costs grow with the square of a number's width, so the tool
registry, executor and overlay validator bound the numbers in input schemas,
tool arguments and overlay documents before the validator sees them.
The registry precheck bounds only local `#` reference chains, so a cycle back
to the root `$id` through a nested `$id` resource reaches the compiler. Beside
`unevaluatedProperties` or `unevaluatedItems`, 0.58.6 overflowed the stack on
such a schema, which aborts the process; 0.60.2 and 0.65.0 compile it.
The feature reaches jsonschema-macros only through a weak optional-dependency
feature, so Cargo.lock and `cargo metadata` resolve jsonschema-macros,
jsonschema-macros-core, proc-macro-crate, toml_edit, toml_parser,
toml_datetime and winnow although none of them is built
(`cargo tree -p gateway --target all -i jsonschema-macros` prints nothing). The
transport inventory records them as resolved, and the syn duplicate exception
lists jsonschema-macros-core among syn 3's parents.

Pull requests do not write CI caches: in a workflow that pull requests trigger,
caches are written only by pushes to `main`. `scripts/build_tools.py check`
enforces this for every step of such a workflow and of every composite action
`.github/actions/<name>/action.yml` (composite actions run inside pull request
jobs too).
It compares action names and input names in lower case, as GitHub resolves
them, and rejects:

- a `Swatinem/rust-cache` step whose `save-if` is absent (the action then
  saves) or is anything other than exactly `${{ github.event_name == 'push' &&
  github.ref == 'refs/heads/main' }}` or `false` (for a job that only restores
  another job's dependency cache);
- `actions/cache` and `actions/cache/save` (`actions/cache/restore` may be used);
- a `cache` input other than `false` on any `actions/setup-*` action, whose
  post step saves the cache it restored, and `actions/setup-go` without
  `cache: false`, because it caches by default;
- an image build cache export: a `cache-to` input or value on a `docker/*`
  action, or `cache-to` anywhere in a `run` command or a step's environment
  (`docker buildx build --cache-to`, `docker buildx bake --set *.cache-to=`);
- two inputs of one step whose names differ only in case;
- a job that calls a reusable workflow (job-level `uses:`) unless its `if` is
  that push-to-`main` expression, or is `github.event_name == 'push'` and it
  calls a workflow in `.github/workflows/` whose jobs pass these same rules, so
  that a release-tag push cannot write a cache through it either.
  `image-candidate` is the second case: tag pushes build release candidates.

A pull request reads `main`'s caches but cannot write one that a later run would
restore; Cargo still checks every restored artifact against its own fingerprint
and rebuilds what differs. Workflows that only a schedule or a manual dispatch
starts are outside this check: `nightly-performance.yml` and
`security-corpus.yml` save their Rust caches.
Within one run, the production image is built once by `gateway-image` and handed
to its consumers as an artifact, and each consumer checks the loaded image ID
against the one that job recorded before using it. The HA release-gate
executables are built once by `ha-release-gate-build` and the rolling-upgrade
pair by `ha-upgrade-pair` in the same way: each leg requires its producer's
success and unpacks the archive only when its SHA-256 matches the one recorded.

Buildx is selected explicitly and its BuildKit daemon image is digest-pinned
for every CI image build, which `scripts/build_tools.py check` recognises by
the build action or by a `docker build` or Compose build command. Action pins
and the exact cargo-audit version remain separate declarations; cargo-audit
installation retains checksum verification. Gitleaks retains its reviewed archive checksum. Rustup and the
setup actions remain the pinned installation trust roots; npm lockfile integrity
continues to authenticate dependency archives. Advisory databases still refresh.

To update tools, change the manifest and native/package/Docker consumers in one
PR, preserve image/action digests and installation verification, run the tool and
publication-gate tests, and run fresh Linux, Windows coverage and production
image builds. Record actual versions in the CI log. A coverage compiler/tool
change needs a baseline comparison without reducing floors. Existing Dependabot
PRs must satisfy this parity contract; do not merge a major Node/Rust Docker bump
without updating and testing the declared compiler/runtime contract.

This pins project-selected executable tools, not every program in a hosted
runner OS. Runner Git, Docker Engine/Compose, system Python bootstrap and OS
utilities remain platform inputs; the shared action selects project Python before
repository scripts run. The runtime OS package set is supplied by the pinned
Distroless image; its package versions and metadata remain in the image inventory.
The candidate image scan and provenance work cover final-image inventory and
attribution; no byte-for-byte hermetic-build guarantee is claimed.


## Final candidate image gate

`image-scan` reads the current build's immutable OCI digest and resolves its
runtime manifest and configuration by digest. Only `linux/amd64` is currently
supported; an additional or missing runtime platform fails until this policy and
its validation are deliberately extended. BuildKit's `unknown/unknown`
attestation descriptors are preserved and distinguished from runnable images.
The runtime configuration's source revision must match the triggering commit.

Trivy 0.74.0 is installed from the checksum recorded in `build-tools.json`.
Every run starts with a fresh cache, downloads the advisory database, and checks
its schema and UTC update time. An unavailable database, age over 48 hours,
future timestamp beyond five minutes, scanner error, malformed report, absent
OS inventory, unsupported/end-of-life OS, or subject/platform mismatch fails the
gate. The scan requests OS and discoverable application packages, all package
inventory and all severities. Repository Trivy configuration and ambient
`TRIVY_*` variables cannot silently alter this policy.

High, critical and unknown-severity findings block, including unfixed findings.
Lower-severity findings remain in the raw evidence. Cargo and npm source audits
remain mandatory: compiled Rust binaries and embedded JavaScript bundles do not
provide a complete language dependency inventory to an image scanner. Passing
this gate is not a claim that every embedded component has been identified.

`image-scan-policy.json` holds any reviewed exceptions; each is listed below.
Each entry requires `advisory`, exact `package`, exact installed `version`,
`owner`, substantive `rationale`, and timezone-qualified `expires`, at most 90
days ahead. Optional `digest` further restricts the exception to one OCI index.
Wildcards, missing fields, duplicates and expired exceptions fail validation.
Review the affected package, vendor advisory and exposure before approving an
exception in a PR; never add blanket exceptions to obtain a green release.
Reports retain both the original finding and the applied review metadata.

### Image scan exceptions

There are none at present.

Removed on 2026-12-03, with the repository owner's approval: the exceptions for
[CVE-2026-121757](https://security-tracker.debian.org/tracker/CVE-2026-121757)
(CP949 to UTF-8 with `//IGNORE`),
[CVE-2026-121758](https://security-tracker.debian.org/tracker/CVE-2026-121758)
(ISO-2022-CN-EXT to UTF-8) and
[CVE-2026-124024](https://security-tracker.debian.org/tracker/CVE-2026-124024)
(UCS-4 to IBM1390/IBM1399), glibc iconv converter over-reads in `libc6`
2.41-12+deb13u5 from the distroless `base-nossl-debian13` runtime base. They
were approved on 2026-11-25 and 2026-11-26 because Trivy then reported the three
findings with unknown severity, which blocked. The removal condition was not
met: Debian's security tracker still lists all three as vulnerable and `no-dsa`
(minor issue) for trixie in `glibc` 2.41-12+deb13u5, with no fixed version for
trixie. The exceptions were removed because they no longer did anything. On
2026-12-03 the pull-request preview scan, which uses the same evaluator and
Trivy options with every exception stripped, passed on two pull requests built
on that runtime base, so no finding in the image is rated high, critical or
unknown any more. The NVD now lists each CVE with a CVSS 3.1 base score of 5.9
(MEDIUM) from the CNA; its own analysis is still "Awaiting Analysis". The
severity Trivy now assigns is inferred from these two facts; the scan report
itself was not read. Exposure is unchanged: exploitation needs
attacker-controlled input and charset passed to `iconv`, and the gateway never
calls `iconv_open` or `iconv`. The entries had to go before they expired on
2026-12-25, because an expired exception fails validation of the whole policy
file, and from then on the release scan and every pull-request preview scan
would have failed. If the scanner's database rates any of the three high,
critical or unknown again, for example after the NVD finishes its own analysis,
the scan blocks again and a new exception needs a fresh review and the owner's
approval.

Debian has since fixed all three in `libc6` 2.41-12+deb13u6
([DSA-6693-1](https://security-tracker.debian.org/tracker/DSA-6693-1)), which
the runtime base now carries, so the paragraph above is history: no exception
for them is needed on this base.

Update the scanner release and its verified official Linux archive checksum
together, run the gate regressions and a real registry scan, and review changes
in package detection. The database intentionally refreshes independently of the
scanner pin. See [Trivy image options](https://trivy.dev/docs/latest/references/configuration/cli/trivy_image/).

CI retains `image-scan-<source SHA>` for 30 days: raw platform JSON inventories,
OCI index, database metadata and `decision.json` with identities, scanner version,
report hashes, unexcepted blocking findings, applied exceptions and gate stage.
A blocked scan also names each blocking finding in the job log: advisory, package,
installed and fixed versions, and severity.
Export this evidence to your release archive for longer retention. Failure to
upload available evidence also fails the job. A failed or skipped scan emits no
passing digest, and promotion requires that output to equal the candidate digest.


## Signed final-image evidence

`image-verification` is a separate required promotion dependency alongside
`image-scan`. The reusable candidate builder alone has OIDC/attestation write
permissions, explicitly granted by its trusted push caller. PR previews remain
read-only. The verifier has read permissions and consumes this run's downloaded
SBOM; it independently retrieves image attestations from GHCR and SBOM-file
provenance from GitHub. It constrains the certificate's source repository,
source ref/commit and reusable signer workflow/commit, rather than trusting those
values merely because they appear in the signed predicate.

The GitHub CLI verifier version and Linux archive SHA are recorded in
`build-tools.json`; the executable is checked before use. The signing and artifact
transfer actions use full commit SHAs. Updating these requires the publication,
scan, evidence and tool-contract regression suites and a real trusted candidate
verification. Failed/skipped verification or a digest different from the scan/build
output prevents promotion. See [operator verification and offline evidence](../RELEASING.md#verifying-image-provenance-and-retrieving-the-sbom).

## Signed ggctl release evidence

`ggctl` release archives follow the same model ([release artifacts](../ggctl.md#release-artifacts)).
`.github/workflows/release-ggctl.yml` builds each target with `--locked`, the
production compiler and no cache, twice, and requires byte-identical archives
and SBOMs. Only its tag-push jobs hold OIDC/attestation write permissions: one
per target attests the archive's SPDX SBOM, and the release job attests the
build provenance of every archive, SBOM and `SHA256SUMS`, checks that each
artifact has all three (`scripts/ggctl_release.py check`), and verifies each
attestation with the pinned GitHub CLI, constrained like the image verifier,
before it drafts a release. The SBOM is generated from Cargo's resolved
metadata for the target, so it lists exactly the locked crates the build
compiles, with their `Cargo.lock` checksums. The build and dry-run jobs that
pull requests run are read-only and hold no secret.

## Reference run tools

The manual reference run of the qualification kit (#389,
`.github/workflows/qualification-reference.yml`, described in
[the qualification kit](qualification.md#reference-run)) needs a throwaway
Kubernetes cluster on its hosted runner. Its three tools and its network
plugin, Calico, are pinned inside that workflow only. They are deliberately not
in `build-tools.json`: every CI job reads that contract, and none of them needs
a cluster.

| Tool | Pin | Source and check | Licence | Why this one |
| --- | --- | --- | --- | --- |
| kind | `v0.33.0`, `kind-linux-amd64` sha256 `aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d` | the kubernetes-sigs/kind GitHub release; the workflow runs `sha256sum --check --strict` before the first use | Apache-2.0 | the newest kind release (2026-08-26) when Part 1 was built; creates the one-node cluster from `docs/deployment/qualification/reference/kind-config.yaml`, with kind's default CNI, kindnet, switched off |
| kubectl | `v1.37.0`, `linux/amd64` sha256 `6129359f4e1f3848a5572ccb0b26cf28b8ca08cef38c95a765b2f64a2c961a2f` | `dl.k8s.io`, the checksum published beside it; checked the same way | Apache-2.0 | the same version as the node image, so there is no client and server skew |
| kindest/node | `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` | the digest kind v0.33.0's release notes name for this image, matching Docker Hub's; pulled by digest | Apache-2.0 | kind v0.33.0's default node image |
| Calico manifest | `v3.33.1`, `manifests/calico.yaml` sha256 `3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495` | `raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml`, the file at the release tag (its git blob matches the GitHub contents API for that tag); Calico publishes no checksum for it, so the sha256 is of those bytes, and the workflow runs `sha256sum --check --strict` before `scripts/calico_manifest.py` reads it | Apache-2.0 (Project Calico, open-source edition) | the reference cluster's network plugin (see below); v3.33.1 (2026-11-16) is the newest stable release, and Calico 3.33's system requirements list Kubernetes 1.35, 1.36 and 1.37, so it supports the pinned v1.37.0 |
| Calico image | `quay.io/calico/calico:v3.33.1@sha256:fc7c26a079896ada2bea3b0bd7732430e0b095a9af726ed2150fe0894d748d4b` | quay.io's tag API and the registry's `Docker-Content-Digest` for the multi-architecture index, which matches the sha256 of the index bytes; pulled by digest | Apache-2.0 | named by the manifest for the `upgrade-ipam` and `install-cni` init containers and `calico-kube-controllers` |
| Calico image | `quay.io/calico/node:v3.33.1@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337` | checked the same way | Apache-2.0 | named by the manifest for `calico-node` and its `ebpf-bootstrap` init container |
| Calico image | `quay.io/calico/third-party-cni-plugins:v3.33.1@sha256:3e1f07559df83c36cc3ff6db7d288e8893893ea9517434d5d9cf1e326737b6f3` | checked the same way | Apache-2.0 (Calico's build of the upstream CNI plugins, also Apache-2.0) | named by the manifest for the `cni-plugins` init container |

Calico replaces kind's default plugin, kindnet, because in reference run
47451886218 kindnet let a new pod's first connections past the egress policies
that already selected it, while Kubernetes requires a pod to be isolated from
the first instant its containers start. Calico is the default the #389
specification named for that case, and the owner approved it. Only the
open-source edition is used: the manifest names the three `quay.io/calico`
images above and nothing else. `scripts/calico_manifest.py` rewrites each
`image:` line to its pin and refuses a manifest image without a pin, a pin the
manifest does not use and any image left on a tag. It reads the manifest as
text, so its refusal of the other spellings of an image key it knows of (a
quoted key, a space before the colon, an explicit key, a flow mapping, a
backslash escape) is a first line of defence only: YAML has more spellings than
a text test can know. The authoritative check is kubectl's own parse of the
pinned manifest before anything is applied: the workflow renders it with
`kubectl create --dry-run=client --output json` to a file (never to the log)
and `scripts/calico_manifest.py --check-rendered` requires every value under an
`image` key, in every object but a CustomResourceDefinition, to be exactly one
of the pins, every pin to be used and at least one object to have containers;
otherwise nothing is created. It also requires every object to be of one of the
eight kinds the v3.33.1 manifest holds, at the same API version:
`CustomResourceDefinition` (`apiextensions.k8s.io/v1`), `DaemonSet` (`apps/v1`),
`Deployment` (`apps/v1`), `PodDisruptionBudget` (`policy/v1`), `ClusterRole`
(`rbac.authorization.k8s.io/v1`), `ClusterRoleBinding`
(`rbac.authorization.k8s.io/v1`), `ConfigMap` (`v1`) and `ServiceAccount`
(`v1`). An object of any other kind is refused whatever it holds, because the
image check cannot speak for it: an admission webhook configuration or an
admission policy, for one, could change the pods and images the cluster runs
after the check has passed. An object of one of the eight kinds that carries a
top-level `items` field is refused as well, because Kubernetes' decoder reads
any object with that field as a list of further objects, whatever its kind
says. A Calico release whose manifest holds a new kind therefore stops the run
until someone has reviewed what that kind does and added it to the script's
list and to this one. The same script sets the Calico CNI
plugin's documented `policy_setup_timeout_seconds` (10 seconds, Calico's own
example value) from the workflow's environment; it relies on Felix's
`endpointStatusPathPrefix`, which defaults to `/var/run/calico` and which the
manifest leaves at that default. Every other byte of the manifest is applied as
Calico published it.

The runner image's own kind and kubectl are never used: the pinned ones come
first on the job's `PATH`, and the driver is given the pinned kubectl
explicitly. The release verification inside the run uses the GitHub CLI version
and checksum from `build-tools.json`, through `scripts/image_evidence.py`, as
the image verifier above does. The reference workloads' own images are pinned
by digest in `deploy/qualification-reference/` and checked by
`scripts/check-supply-chain.py` with the rest of `deploy/`.

To update a pin, take the new kind release's binary checksum and the node image
digest from its release notes, take kubectl's checksum from `dl.k8s.io` for the
node image's Kubernetes version, change the workflow and this table in one pull
request, and dispatch a reference run. To update Calico, pick a stable release
whose system requirements list the node image's Kubernetes version, take the
sha256 of `manifests/calico.yaml` at its tag and the index digest of every image
that file names from quay.io, and change `CALICO_VERSION`,
`CALICO_MANIFEST_SHA256`, `CALICO_IMAGES` and this table together. `ReferenceWorkflowTests` in
`scripts/test_qualification.py` requires every pin in the workflow to appear
here.

The alert drill of Part 3 adds two images to the reference overlay, both in
`deploy/qualification-reference/40-monitoring.yaml` and pinned there by digest
like the other reference workloads; the owner approved them with Part 3 on
9 December 2026. Its webhook stub reuses the overlay's pinned nginx.

| Image | Pin | Source and check | Licence | Why this one |
| --- | --- | --- | --- | --- |
| Prometheus | `quay.io/prometheus/prometheus:v3.14.0@sha256:5ce7540c3c00ef4ab0c9d2c995c6a5b9c421f44b4a115d97a2c7af3b1c21cbb0` | quay.io's tag API and the registry's `Docker-Content-Digest` for the multi-platform index, which matches the sha256 of the index bytes (checked on 2026-12-09); pulled by digest | Apache-2.0 (Prometheus); the image's base is BusyBox, GPL-2.0 | the version of the `promtool` pinned in `build-tools.json`, 3.14.0, so the reference cluster evaluates the shipped rules with the Prometheus their rule tests use |
| Alertmanager | `quay.io/prometheus/alertmanager:v0.35.1@sha256:03d4e362b9948eee910802ddac55f9175b320862a2de1fdef5206c3213875a09` | checked the same way | Apache-2.0 (Alertmanager); the image's base is BusyBox, GPL-2.0 | the newest stable Alertmanager release (2026-11-24) when Part 3 was built |

Prometheus 3.14 has had no patch release: the later patch releases of the 3.13
long-term-support line and 3.15.1 carry security fixes that 3.14.0 lacks (a
newer Go for `net/http` and `crypto/tls`, `golang.org/x/net` for HTTP/2,
`klauspost/compress`, gRPC, and two distrusted CA certificates). The exposure is
small: the cluster is thrown away after each reference run, nothing outside it
connects to Prometheus, and the drill reaches its API only through
`kubectl port-forward` on the runner's loopback. Moving to a patched release
means moving `promtool` in `build-tools.json` with it, which is a change of its
own.

Both images are built `FROM quay.io/prometheus/busybox-<os>-<arch>` and run as
`nobody`, as their Dockerfiles at those tags say: their binaries are
Apache-2.0, and their base is BusyBox, under GPL-2.0. The overlay already runs
BusyBox (the pinned `busybox:1.37.0` of the network probes and the gateway's
init container), so this adds no new licence class. The run pulls both images
by digest from quay.io onto its throwaway cluster; the project neither
rebuilds nor publishes them.

To update either, take the new index digest from quay.io's tag API and the
registry's `Docker-Content-Digest`, keep Prometheus at the `promtool` version in
`build-tools.json`, and change `40-monitoring.yaml` and this table in one pull
request. `ReferenceMonitoringOverlayTests` in `scripts/test_qualification.py`
requires both pins to appear here exactly as the overlay has them.


## Minimal production runtime

The gateway uses the digest-pinned `gcr.io/distroless/base-nossl-debian13:nonroot`
runtime. Debian 13 glibc supports the older Rust builder ABI; the actual loader
and running-image tests enforce compatibility. The base retains CA roots,
DNS/NSS, fixed tzdata 2026f and Debian package metadata for scanning. Shells,
apt, curl, Perl, mount utilities and OpenSSL are absent. Gateway uses Rustls,
and Linux linkage requires only glibc and libgcc.

The builder extracts the official Debian 13 `libgcc-s1` and `gcc-14-base`
14.2.0-19 data archives, each pinned by Docker `ADD --checksum`. Package names,
versions and architecture are checked before extraction. Complete package data
and matching `status.d`/checksum metadata enter the runtime; maintainer scripts
are not executed and no builder libraries are copied. The image check requires
libgcc inventory, rejects OpenSSL libraries and metadata, and verifies both the
tzdata package metadata and the actual timezone database version. The old
Debian 12 timezone overlay is removed because the new base supplies fixed data.
The scan still permits no exceptions.

The deployed UID/GID remains **10001:10001**, the working directory remains `/`,
and the home is `/nonexistent`. Existing volume and secret ownership rules are
unchanged. Writable application state still requires explicit volumes; the CI
runtime check exercises SQLite and file audit output under a writable `/tmp`
with a read-only root filesystem, all capabilities dropped, and no new privileges.

Docker liveness and Compose readiness use the one-shot native command:

```sh
docker exec <gateway-container> /usr/local/bin/gateway healthcheck http://127.0.0.1:8080/readyz
```

It accepts only a literal loopback IP (IPv4 or IPv6) and `/livez`, `/readyz` or
`/startupz`. Set the URL port to match a customized listener. HTTPS uses normal
certificate validation; use an externally configured orchestrator probe if your
inbound TLS certificate or client-certificate requirements cannot serve a local
probe. The command requires HTTP 200, has a two-second request deadline, ignores
proxy settings, rejects redirects, and does not load application configuration
or secrets. It exits nonzero on failure. For troubleshooting, use host tools or
a separate authorized debug container: `docker exec ... sh` is no longer available.

PR image builds now load and exercise the actual image, including shared-library
resolution, CA files, native probes, user identity, read-only storage and clean
shutdown. A fresh, pinned Trivy scan uses the same inventory evaluator as the
release gate and allows no exceptions. The trusted candidate is independently
scanned by immutable registry digest, exercised again, and signed/verified before
promotion. The required Compose bootstrap/restore, dev traffic, Rust, HA, frontend
and source dependency checks remain in place.

The September 2026 remediation removed all 21 installed packages implicated in
the previous 83 blocking records. A base-image scan found 11 OS packages with zero
high/critical/unknown findings, without suppressions. Lower-severity findings
remain visible in raw evidence. This is a dated scan result, not a permanent
vulnerability-free guarantee: every release refreshes advisory data, and base
image digest updates must pass these same checks.

## Cargo source, license and architecture policy

Run `python scripts/cargo_policy.py install` and
`python scripts/cargo_policy.py check` for the locked full workspace.
The [Cargo policy guide](cargo-dependency-policy.md) records the reviewed
license/source rules, exact duplicate exceptions and report format. This check
also gates promotion; cargo-audit and dependency review remain independent.
