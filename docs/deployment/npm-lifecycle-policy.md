# Dependency lifecycle review

Issue #430 covers dependency installation in both npm projects, Cargo's embedded
UI build, Docker and CI. Node and npm versions come from `build-tools.json`;
the capability fixture must run on that exact npm (currently 11.21.3).

## Reviewed inventory

`npm-script-policy.json` records every lockfile location with `hasInstallScript`,
including optional packages for other platforms. Each entry binds the decision
to its version, resolved tarball URL, SHA-512 integrity and platform conditions.
It also records the published scripts, reviewed source hashes and rationale.
Tarballs were downloaded without installing them, checked against lockfile
integrity and read without extracting or executing their contents.

| Package | Projects | Published lifecycle behavior | Decision |
| --- | --- | --- | --- |
| esbuild 0.28.2 | root | `postinstall: node install.js`; selects a platform binary, may rewrite its launcher, validates the version, and can invoke npm or fetch a fallback binary | Deny; use the locked platform optional dependency |
| workerd 1.20261216.1 | root | `postinstall: node install.js`; selects and validates the native binary, optimizes its launcher, and can fetch a fallback binary | Deny; use the locked platform optional dependency |
| fsevents 2.3.3 | root, admin-ui | Lockfile flags install scripts, but the published archive has no install hook or `binding.gyp`; explicit build/prepublish scripts compile the Darwin addon | Deny conservatively; optional Darwin-only watcher |

Esbuild is locked only by the root package since Vite 8 replaced it with
Rolldown and Oxc in the admin UI; the admin UI inventory is fsevents alone.
Esbuild's native dependencies cover Linux, Windows and other platforms. Workerd
provides Linux, Darwin and Windows binaries. Keep optional dependencies enabled;
an absent platform binary should fail the build instead of starting a second,
unreviewed installation. Linux and Windows are the clean-build qualification
targets. The fsevents inventory is retained even on those platforms, where npm
does not install it.

## Supported npm policy

The project `package.json` field `allowScripts` and `.npmrc` setting
`strict-allow-scripts=true` are the supported mechanism. Use exact resolved URLs
for decisions; do not grant a package-name-wide approval. The separate inventory
binds decisions to integrity as well as URL/version and covers foreign-platform
dependencies that npm's platform-specific preflight may skip.

The executable proof is:

```sh
python -m unittest discover -s scripts -p 'test_npm_script_policy.py' -v
```

It serves harmless temporary tarballs over a loopback-only HTTP server (no public
registry), whose only hook writes a marker in their own
temporary installation directory. It verifies noninteractive rejection before
execution, explicit denial, explicit approval of one resolved identity, rejection
of a changed identity, and intentional `npm run build`. It does not publish or
modify any real dependency. A mismatched Node/npm version fails the fixture.

The [npm ci documentation](https://docs.npmjs.com/cli/v11/commands/npm-ci/)
describes the policy, but executable results on the pinned version are the
compatibility gate. `ignore-scripts` suppresses npm's strict preflight as well as
hooks, so it is not a substitute for detecting newly unreviewed dependencies.
No production dependency currently needs permission to run an install hook.

## Enforced install boundaries

- Root Cloudflare package: dependencies stay denied; explicit test, typecheck,
  Wrangler and deployment commands remain intentional executable code.
- Admin UI: the same committed policy for local installs, CI and Cargo.
- `gateway/build.rs`: verify tool versions and review inputs before npm; policy
  and installer changes must invalidate Cargo's embedded-UI build.
- Docker: copy the policy and installer required by the real Cargo build.
- Tooling: use lockfile-installed executables; `npx --no-install` must fail if a
  command is absent instead of downloading it.

From the repository root, install with:

```sh
node scripts/npm-script-policy.mjs install .
node scripts/npm-script-policy.mjs install admin-ui
```

The dependency-free Node gate checks the review before invoking the pinned npm,
with strict policy enabled, hook bypasses disabled and optional packages included.
Both project manifests also run the inventory check as their own `preinstall`, so
ordinary `npm ci` and dependency updates verify the inventory. npm's strict
preflight rejects unreviewed dependencies before any dependency hooks; the
project preinstall checks denied identities after npm has installed them. There
are no approved dependency hooks. The root package no longer uses
`--ignore-scripts`, because that disables strict preflight; exact explicit denials
preserve its no-dependency-script behavior while detecting new hooks.

CI checks both inventories, independently of the runner's platform. A policy
change invalidates Cargo's UI build. Docker includes the same checker and policy.
Never use an approval-all flag or bypass the checker to get an upgrade through.
Explicit `npm run build`, tests and lockfile-installed tools still run normally.


## Dependency upgrades

The root package previously overrode `miniflare@5.20260903.0-alpha`'s pinned
Sharp dependency to `0.35.4`, the patched version for
[GHSA-rgj7-g3m4-5g8c](https://github.com/advisories/GHSA-rgj7-g3m4-5g8c).
Miniflare `5.20260911.1-alpha` (Wrangler 4.131.2) depends on Sharp `0.35.4`
itself, so the override was removed; a future Miniflare that regresses Sharp
would need a new, version-limited override. Wrangler 4.148.0 and earlier pin a
Miniflare whose Sharp is older than `0.35.5`, the fix for its bundled librsvg
advisory [GHSA-wq5f-xc86-pv6w](https://github.com/advisories/GHSA-wq5f-xc86-pv6w);
Wrangler 4.149.0 (Miniflare `5.20261006.1-alpha`) and the current 4.153.0
(Miniflare `5.20261023.0-beta`) depend on Sharp `0.35.5` themselves, so no
override is needed. Wrangler 4.152.0 and earlier pin a Miniflare whose undici
is `7.30.0` or older; Miniflare `5.20261023.0-beta` pins undici `7.30.1`, past
the October undici advisories (GHSA-4qv8-2p9j-2685, GHSA-f72v-6w45-q472,
GHSA-xjj6-f33q-929c, GHSA-4w7w-5xrc-9h26, GHSA-2m5v-pch6-74hx,
GHSA-qrxm-fqhp-jwvm, GHSA-9fm3-97px-rjf6, GHSA-55wc-3pg8-jfw6), so no undici
override is needed either. Both lockfiles select source-map-js `1.2.4`,
past [GHSA-68fv-2mgg-jv7q](https://github.com/advisories/GHSA-68fv-2mgg-jv7q),
and both npm projects use Vitest `5.0.3` or later, past the fix for
[GHSA-82fw-gwwq-j7x9](https://github.com/advisories/GHSA-82fw-gwwq-j7x9),
and Vite `8.3.4` or later, past the dev-server fixes for
[GHSA-rq7h-c2jc-7f22](https://github.com/advisories/GHSA-rq7h-c2jc-7f22),
[GHSA-vfpm-58rq-9qcg](https://github.com/advisories/GHSA-vfpm-58rq-9qcg) and
[GHSA-9jrq-w75r-8gcw](https://github.com/advisories/GHSA-9jrq-w75r-8gcw).
These updates do not require dependency install hooks.

The root package overrides `miniflare@5.20261216.0`'s ws dependency to
`8.23.1`, past `8.23.0`, the first patched 8.x release for
[GHSA-37g9-w4hg-h9qr](https://github.com/advisories/GHSA-37g9-w4hg-h9qr)
(unbounded automatic pong responses). The Miniflare of every Wrangler release
up to 4.170.0 pins ws `8.21.0` exactly. Miniflare `5.20261201.0-beta`
(Wrangler 4.171.0) depends on ws `8.23.1` itself, so the override no longer
changes the lockfile. ws reaches the root project only through Wrangler's
Miniflare, the local Worker runtime; it is not part of the deployed Worker, the
gateway image or the admin UI, whose lockfile has no ws. The override is
limited to that reviewed Miniflare version, so a Wrangler update that moves
Miniflare drops it, and `npm audit` reports the advisory again if that
Miniflare pins an affected ws. Remove it once the Miniflare that Wrangler
brings depends on ws `8.23.0` or later itself and clean installs, audits and
the local runtime smoke check (`wrangler dev` starts and serves requests) pass.
Miniflare `5.20261216.0` (Wrangler 4.176.0) also depends on ws `8.23.1` itself,
so it meets the first condition; the override stays until the smoke check has
passed with it. With containers disabled, `wrangler dev` 4.176.0 starts and runs
the Worker, but the Worker answers from its container, so the check needs a
Docker daemon. ws `8.23.1` has no install hooks.

1. Use the pinned tools and produce a proposed lockfile without running hooks:
   `npm install --package-lock-only --ignore-scripts <package>@<version>` in the
   appropriate project. This is a review preparation command; do not use that
   override to install `node_modules` or run a build.
2. Run `node scripts/npm-script-policy.mjs check` from the repository root.
   Added or removed flagged locations, versions, resolved URLs, integrity, and
   platform changes fail review, including optional packages for other OSes.
3. For each changed entry, fetch the proposed tarball as data, verify its SRI,
   and inspect its package manifest, lifecycle entrypoints, native build files
   and any code they invoke. Record the exact identity, published scripts,
   reviewed source hashes, platform conditions and reason in the inventory.
   Never execute an unreviewed dependency's hook as part of reviewing it.
4. Update the matching exact URL denial in the project's `allowScripts`.
   No current dependency needs an install hook. An exception would require a
   separate code and policy review, because the gate refuses `allow: true`.
5. Run the installer and required checks. Linux supply-chain CI and Windows
   npm-policy CI run the real npm marker fixtures and inventory mutations.
   Both platforms test and build the UI and test/typecheck the root package;
   Linux additionally builds the Docker image and exercises the live gateway.

The marker fixture also replaces tarball bytes without changing the approved
URL and verifies npm rejects the integrity mismatch before the hook runs.
The review-gate suite covers both projects, foreign-platform optional packages,
alias locations, broad approvals, missing checks, new project hooks and config
bypasses. The Windows job is a required image-promotion dependency.

Dependabot proposals follow this same process. Do not auto-update the review
inventory from a new lockfile or automatically approve a new installer. Normal
package code, explicit build/test scripts and executable binaries still require
ordinary dependency and code review; this gate controls install lifecycle code.
