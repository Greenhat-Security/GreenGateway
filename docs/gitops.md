# Keeping a configuration bundle in Git

**Status: alpha.** This page describes how to keep a [configuration bundle](configuration-bundles.md) in a Git repository and check every change to it offline in CI with [`ggctl`](ggctl.md), using only the commands `ggctl` has today. It is part of issue #242 and follows [ADR-0008](adr/0008-setup-cli-and-configuration-bundles.md), which is still Proposed. It covers authoring, review and drift checks; it does not cover [planning and applying](ggctl.md#plan-apply-and-rollback) a change to a running gateway or [rendering deployment files](ggctl.md#deploy-render).

## What the gateway does and does not do

The gateway never pulls from Git. It has no Git client, no repository polling and no webhook receiver, and `ggctl` runs no Git command. These are [non-goals of ADR-0008](adr/0008-setup-cli-and-configuration-bundles.md#non-goals), and #242 describes GitOps for this project as deterministic local validation, diff and exit codes that CI can act on.

Git, review and delivery belong to your own tools: your repository host, your CI system and whatever delivers files to the host that runs the gateway. `ggctl` checks what they hold, offline, and reports through its exit code and a [JSON or SARIF report](ggctl.md#output-contract).

A gateway takes its configuration from the [environment](configuration.md), from a mounted [bundle](configuration-bundles.md), or, on a standalone host, from its own [ledger](configuration-ledger.md). The pipeline below works the same for all three; [the last step](#optional-apply-through-a-standalone-gateways-ledger) is only for a ledger. [`ggctl deploy render`](ggctl.md#deploy-render) writes the files that run a bundle on Docker Compose, Kubernetes or Cloudflare.

The examples use one layout throughout. The bundle lives at `deploy/bundle` in the repository. CI checks the deployed revision out under `deployed/` and the proposed one under `candidate/`, so its paths are `deployed/deploy/bundle` and `candidate/deploy/bundle`.

## Create the bundle

```sh
ggctl init --profile production --output deploy/bundle
ggctl validate deploy/bundle --strict
```

[`init`](ggctl.md#init) writes `bundle.yaml`, the documents it pins and a `.gitattributes` holding `* text eol=lf`. Commit the whole directory, `.gitattributes` included: the reader requires LF line endings ([files and the directory](configuration-bundles.md#files-and-the-directory)), and it ignores dot entries such as `.git` and `.gitattributes`.

No file `init` writes holds a secret or a credential. When a later edit adds a sensitive setting, write it as a `{ secret: <alias-id> }` reference ([secret references](configuration-bundles.md#the-deployment-document)), never as a value.

`init` never overwrites: an `--output` directory that holds anything is refused with exit `5`. Its exit codes are `0` written, `3` invalid answers (or an answers file over 64 KiB), `5` when the directory holds anything, `2` for an answers file that is not a regular file or that another account could change, and `1` when the answers could not be read or the bundle could not be written ([`init`](ggctl.md#init)).

## Change and pin

Edit a referenced document, then pin and validate the bundle and commit the document and `bundle.yaml` together:

```sh
ggctl pin deploy/bundle
ggctl validate deploy/bundle --strict
git diff deploy/bundle   # the document, and one pin in bundle.yaml
```

Pin when you author a change, never in CI: CI checks the pins you committed ([Review a bundle change in CI](ggctl.md#review-a-bundle-change-in-ci)). A pin is integrity metadata, not a signature, so review a change before you pin it. [`pin`](ggctl.md#pin) exits `0` when the bundle is pinned or already was, `3` for an invalid bundle or a pin it cannot replace in place, `5` when `bundle.yaml` changed while it was being pinned, and `1` when the bundle could not be read or written.

## Check in CI

The steps below are generic `run:` steps in the style of the [`validate`](ggctl.md#validate) reference. Use them with any CI system.

**Setup.** Install one pinned `ggctl` release: download the archive for the runner's platform and `SHA256SUMS` from a fixed release, never the newest one, then check the archive's digest against `SHA256SUMS` and verify its build provenance with `gh attestation verify`, both as [Verifying a release](ggctl.md#verifying-a-release) describes, before putting `ggctl` on `PATH`. A matching checksum alone does not show who built the archive. Use that one release for both checkouts. The `ggctl` steps run offline and need read-only access to the repository and no secrets. `gh attestation verify` calls the GitHub API, so it needs the CI system's own read-only token, unless you pass the release's attestation bundle with `--bundle` as that section describes.

### Pull-request gate

On a pull request that changes the bundle, validate the candidate and compare it with what is deployed:

```yaml
- name: Validate the configuration bundle
  run: ggctl validate candidate/deploy/bundle --strict --warnings-as-errors --format sarif > bundle.sarif
- name: Compare the bundle with the deployed revision
  run: ggctl diff candidate/deploy/bundle --against deployed/deploy/bundle --strict --format sarif > change.sarif
```

`validate` exits `0` for a valid bundle, `3` for an invalid one or any warning under `--warnings-as-errors`, and `1` when the bundle could not be read. `diff` exits `0` when both bundles were compared, whether or not they differ, so a valid change passes this step. Use `--format json > change.json` instead of SARIF when a later step decides on the change; [Review a bundle change in CI](ggctl.md#review-a-bundle-change-in-ci) shows a step that requires review of every change carrying a [risk code](semantic-diff.md#risk-codes) (its examples check the bundle out at `candidate/bundle`; in this layout use `candidate/deploy/bundle` and `deployed/deploy/bundle`).

The offline [`doctor`](ggctl.md#doctor) can run beside them. It has no SARIF output, and exits `0` when no required check failed, `3` when one did and `1` when the bundle could not be read:

```yaml
- name: Run the offline doctor
  run: ggctl doctor candidate/deploy/bundle --format json > doctor.json
```

### Drift check

A separate job, run on a schedule or after each delivery, compares what is deployed with the merged commit and fails on any difference:

```yaml
- name: Check for drift
  run: ggctl diff candidate/deploy/bundle --against deployed/deploy/bundle --strict --check
```

Exit `4` with `diff.drift_found` means the two differ ([`diff`](ggctl.md#diff)). Both sides are Git revisions, so this does not inspect the files on the host. To check a running gateway in bundle or ledger mode, compare the bundle with it instead: `ggctl diff deploy/bundle --server URL --token-file FILE --check` ([`diff --server`](ggctl.md#diff-server)). Do not put `--check` on a pull request that is meant to change the bundle: it exits `4` on every intended change.

### Reports

Write reports outside the bundle directory, or `--strict` refuses them as files the manifest does not reference. A JSON or SARIF report is written for exits `0`, `3` and `4`, so keep it from a failing step. Exit `2`, a usage error, writes nothing to standard output ([output contract](ggctl.md#output-contract)), and exit `1` means the input could not be read.

## Environment-mode deployments

A deployment that stays in environment mode gets the same checks for its [environment file](ggctl.md#environment-files). On a pull request:

```yaml
- name: Validate the gateway environment
  run: ggctl validate --env candidate/deploy/gateway.env --strict --warnings-as-errors --format sarif > env.sarif
```

In the drift job only:

```yaml
- name: Check the environment for drift
  run: ggctl diff --env candidate/deploy/gateway.env --against-env deployed/deploy/gateway.env --check
```

Findings name a line and a setting, never a value. Commit no secret value: keep each secret-bearing setting in its documented `*_FILE` form, such as [`DATABASE_URL_FILE`](configuration.md#database_url_file), or as a secret reference, with placeholder paths only and nothing that looks like a token. The environment doctor warns about a client secret held inline (`doctor.inline_client_secret`, [environment doctor checks](ggctl.md#environment-doctor-checks)):

```sh
ggctl doctor --env deploy/gateway.env
```

## Optional: apply through a standalone gateway's ledger

A standalone gateway started with `GATEWAY_CONFIG_SOURCE=ledger` serves the desired revision of its own [configuration ledger](configuration-ledger.md), so a change is applied through its admin API instead of by replacing files on the host. Seed the ledger once, on the host, before the first start ([`ledger seed`](ggctl.md#ledger-seed)):

```sh
ggctl ledger seed deploy/bundle --state-dir /var/lib/greengateway
```

A pipeline then plans the reviewed bundle, and applies exactly that plan after its risk codes are approved ([`plan`, `apply` and `rollback`](ggctl.md#plan-apply-and-rollback)):

```sh
ggctl plan deploy/bundle --server https://gateway.example.test/v1/admin --token-file admin.token --format json > plan.json
ggctl apply deploy/bundle --server https://gateway.example.test/v1/admin --token-file admin.token --plan PLAN_ID --if-match ETAG --acknowledge risk.egress_broadened
```

`admin.token` is a file, readable only by the pipeline, that holds an admin bearer token. `PLAN_ID` and `ETAG` are `result.plan.id` and `result.plan.baseEtag` in `plan.json`; the risk code is an example. Name each risk code the reviewer accepted with its own `--acknowledge`, and never fill them in from the plan automatically: that would accept a risk nobody read. A plan expires after 15 minutes, so plan again when approval takes longer. A change of the policy alone, or of the tools alone, is served at once unless you add `--stage-only`. Any other is served after the gateway next restarts; `apply --wait` waits for that, and [`status`](ggctl.md#status-and-history) reports whether a restart is pending.

The seed cannot be redone or replaced: a second run exits `5` with `ledger.exists`. After a change is merged and before it is applied, `ggctl doctor deploy/bundle --state-dir /var/lib/greengateway` warns `state_dir.ledger_drift` ([`doctor`](ggctl.md#doctor)). Stop the gateway before you run `doctor --state-dir`, because its lock does not show that the gateway is stopped.

The state directory is host state, not part of the bundle: keep it out of the repository.

## Recovery

To undo a change, revert its commit and deliver the result again ([ADR-0008, "Recovery and lockout"](adr/0008-setup-cli-and-configuration-bundles.md#bootstrap-model)). A gateway in ledger mode can also return to an earlier revision with `ggctl plan --rollback` and [`rollback`](ggctl.md#plan-apply-and-rollback), or offline, when nobody can sign in, with [`ledger rollback`](ggctl.md#ledger-rollback). Revert the commit too, or the next apply brings the change back.

## Exit codes at a glance

`2` is a usage error for every command. The full list is [Exit codes](ggctl.md#exit-codes).

| Command | Exit codes | Meaning |
| --- | --- | --- |
| `init` | `0`, `1`, `2`, `3`, `5` | `0` written; `3` invalid answers (or an answers file over 64 KiB); `5` the output directory holds anything; `2` an unsafe answers file; `1` the answers could not be read or the bundle could not be written. |
| `validate` | `0`, `1`, `2`, `3` | `0` valid; `3` invalid, or any warning under `--warnings-as-errors`; `1` the input could not be read. |
| `pin` | `0`, `1`, `2`, `3`, `5` | `0` pinned or already pinned; `3` invalid, or a pin that cannot be replaced in place; `5` `bundle.yaml` changed while pinning; `1` read or write failure. |
| `diff` | `0`, `1`, `2`, `3` | `0` compared, whether or not they differ; `3` either is invalid or they cannot be compared; `1` either could not be read. |
| `diff --check` | `0`, `1`, `2`, `3`, `4` | `0` no difference; `4` any difference (`diff.drift_found`); `3` and `1` as for `diff`. |
| `doctor` | `0`, `1`, `2`, `3` | `0` no required check failed; `3` one did; `1` the input could not be read. |
| `doctor --state-dir` | `0`, `1`, `2`, `3`, `5` | `0` no required check failed; `3` one did, or the directory is not admissible; `5` the state directory is locked; `1` read failure. |
| `ledger seed` | `0`, `1`, `2`, `3`, `5` | `0` seeded; `3` invalid bundle or unusable state directory; `5` locked, or a ledger already exists (`ledger.exists`); `1` read or write failure. |
