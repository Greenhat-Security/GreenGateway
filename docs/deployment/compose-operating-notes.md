# Docker Compose operating notes

This page records the facts of the gateway image and of the Compose files
checked in at the repository root, for a gateway in environment mode
([GATEWAY_CONFIG_SOURCE](../configuration.md#gateway_config_source)). It is a
status view of main: it states what the files set and what CI runs against
them, and it gives no deployment, rollout or rollback procedure and no
security profile. Each section ends with the CI jobs or tests that check its
statements, and the [last section](#not-covered-by-tests) lists the
statements that rest on the files alone. Cluster mode has a separate example,
[docker-compose.ha.yml](docker-compose.ha.yml) (labelled example-only in its
header), outside this page's scope.

## The image

The [Dockerfile](../../Dockerfile)'s runtime stage starts from the distroless
`base-nossl-debian13:nonroot` image, pinned by SHA-256 digest. It runs as
`USER 10001:10001`, the `greengateway` account of its `/etc/passwd`, with
home `/nonexistent` and shell `/sbin/nologin`. The entrypoint is
`/usr/local/bin/gateway`, the working directory is `/`, `HOME` is
`/nonexistent`, and port `8080` is exposed. The image sets no gateway
setting, because a gateway that starts from a bundle or a ledger refuses any
it finds in its environment. `LISTEN_ADDR` defaults to `0.0.0.0:8080`.

The image's `HEALTHCHECK` runs
`gateway healthcheck http://127.0.0.1:8080/livez` every 30 seconds, with a
3-second timeout, a 5-second start period and 3 retries
([lifecycle probes](production-data-plane.md#lifecycle-probes)). The image
has no shell, `curl`, `apt`, Perl, mount tools or OpenSSL libraries.

**Verified by:** `.github/workflows/ci.yml#image-preview`; `.github/workflows/ci.yml#image-scan` (both run `scripts/check-runtime-image.py`, see [What CI runs](#what-ci-runs))

## The checked-in Compose file

This file runs the gateway from environment variables. For a [configuration bundle](../configuration-bundles.md), [`ggctl deploy render --target compose`](../ggctl.md#deploy-render) writes a Compose project instead.

[docker-compose.yml](../../docker-compose.yml) defines one `gateway` service,
built from the repository root with the Dockerfile above. It sets:

- `LISTEN_ADDR`: `0.0.0.0:8080`
  ([LISTEN_ADDR](../configuration.md#listen_addr)), published as
  `8080:8080`.
- `SHUTDOWN_DRAIN_DELAY_MS`: `5000`
  ([SHUTDOWN_DRAIN_DELAY_MS](../configuration.md#shutdown_drain_delay_ms)).
- `SHUTDOWN_TIMEOUT_MS`: `30000`
  ([SHUTDOWN_TIMEOUT_MS](../configuration.md#shutdown_timeout_ms)).
- `AUDIT_DRAIN_TIMEOUT_MS`: `5000`
  ([AUDIT_DRAIN_TIMEOUT_MS](../configuration.md#audit_drain_timeout_ms)).
- `stop_signal: SIGTERM` and `stop_grace_period: 45s`.
- `AUDIT_SQLITE_PATH`: `/tmp/greengateway-audit.sqlite`
  ([AUDIT_SQLITE_PATH](../configuration.md#audit_sqlite_path)), the audit
  store of record the default
  [AUDIT_DURABILITY](../configuration.md#audit_durability) needs. The file's
  own comment says the audit file "survives a gateway restart in the same
  container, not a recreated one", and that keeping the history needs a
  volume writable by UID 10001 with `AUDIT_SQLITE_PATH` pointed at it.
- A healthcheck that runs
  `gateway healthcheck http://127.0.0.1:8080/readyz` every 5 seconds, with a
  3-second timeout, 12 retries and a 5-second start period, in place of the
  image's `/livez` check.

How the three shutdown settings and the grace period relate is described in
[shutdown signals](production-data-plane.md#shutdown-signals) and the
[graceful termination
budget](production-data-plane.md#graceful-termination-budget).

**Verified by:** `gateway/tests/audit_durability_startup.rs#the_default_refuses_a_standalone_gateway_with_no_audit_store_of_record` (the default needs an audit store of record); the values themselves are not started as written by CI (see [What CI runs](#what-ci-runs))

## The Connections overlay

[docker-compose.connections.yml](../../docker-compose.connections.yml) lists
its preconditions in its header. Before starting it:

1. create `./var/greengateway` owned and writable by UID/GID 10001;
2. create `./secrets/greengateway` owned by UID/GID 10001 with mode `0700`;
3. place exactly 32 raw random bytes in
   `./secrets/greengateway/local-secret-primary.key` with mode `0600`.

The same header says never to commit either host directory, and to back up
the SQLite database, WAL and SHM boundary separately from the master key.

**Verified by:** none; no CI job starts this overlay (see [Not covered by tests](#not-covered-by-tests))

## Development overlays

[docker-compose.dev.yml](../../docker-compose.dev.yml) is the development
stack for work on the gateway itself. It adds a JWKS sidecar and three
echo upstreams, each on the `python:3-slim` image named by tag, not by
digest, and sets the gateway's `POLICY_FILE` to the mounted `dev/policy.json`
and its `AUDIT_SQLITE_PATH` to `/tmp/greengateway-dev-audit.sqlite`. It also
sets `PRINCIPAL_SQLITE_PATH` and `SERVICE_TOKEN_SQLITE_PATH` under `/tmp`, for
the Identities and Tokens pages; all of these are lost with the container.
[docker-compose.load.yml](../../docker-compose.load.yml) raises the gateway's
rate limits for the load harness. Both are for development and measurement.

[docker-compose.quickstart.yml](../../docker-compose.quickstart.yml) stands
alone and is what the README's quick start runs. It uses the published image
and keeps its policy and records in a volume. Its other images are named by
tag. It is for evaluation on one machine.

**Verified by:** `.github/workflows/ci.yml#dev-traffic-smoke` (the development overlay and the quick start)

## What CI runs

- `scripts/check-runtime-image.py` runs in `image-preview` (pull requests)
  and `image-scan` (pushes). It checks that the image's user is
  `10001:10001`, its working directory `/`, its entrypoint
  `/usr/local/bin/gateway` and its healthcheck the `/livez` command above.
  It creates the container with `--read-only`, a `tmpfs` at `/tmp`,
  `--cap-drop=ALL` and `--security-opt=no-new-privileges`; checks that the
  filesystem has no `bin/sh`, `bin/bash`, `usr/bin/curl`, `usr/bin/perl`,
  `usr/bin/apt` or mount binary and no `libssl` or `libcrypto`; waits for
  `/readyz` to answer `200`; and checks that `docker stop --time 45` ends the
  container with exit code `0`. Those flags are what the check uses, not
  settings of the Compose files.
- `dev-traffic-smoke` starts `docker-compose.yml` only merged with
  `docker-compose.dev.yml`, so CI does not start the base file's values as
  written.
- `ha-compose-example` runs the cluster example, outside this page.
- `scripts/check-supply-chain.py`, run by `supply-chain`, requires a SHA-256
  digest for container images only in the workflows, the Dockerfile,
  `docs/deployment/docker-compose.ha.yml` and the YAML files under `deploy/`.
  It does not read the root Compose files.

**Verified by:** `.github/workflows/ci.yml#image-preview`; `.github/workflows/ci.yml#image-scan`; `.github/workflows/ci.yml#dev-traffic-smoke`; `.github/workflows/ci.yml#ha-compose-example`; `.github/workflows/ci.yml#supply-chain`; `scripts/check-runtime-image.py#runtime_check`; `scripts/check-supply-chain.py#check`

## What the checked-in files do not set

No service in the root Compose files sets `read_only`, `cap_drop`,
`security_opt` or `user`; the Connections overlay marks only its secrets
bind mount read-only, and the user comes from the image. The checked-in files
carry no Compose rollout or rollback procedure. Rollback of a proxy route is
described in [production-data-plane.md](production-data-plane.md#rollback),
and going back from cluster to standalone in
[the rollback boundary](rollback-boundary.md).

**Verified by:** none; read from the files (see [Not covered by tests](#not-covered-by-tests))

## Not covered by tests

These statements rest on the checked-in files alone:

- Every value of [docker-compose.yml](../../docker-compose.yml) listed above:
  CI starts the file only merged with the development overlay.
- The Connections overlay's preconditions
  ([docker-compose.connections.yml](../../docker-compose.connections.yml));
  no CI job starts it.
- The image's base, digest pin, the login shell of its `/etc/passwd` entry,
  `LISTEN_ADDR`, `HOME`, `EXPOSE` and the `HEALTHCHECK` interval, timeout,
  start period and retries ([Dockerfile](../../Dockerfile)), beyond what
  `check-runtime-image.py` checks.
- The development overlay's `python:3-slim` images named by tag
  ([docker-compose.dev.yml](../../docker-compose.dev.yml)) and the load
  overlay's raised rate limits
  ([docker-compose.load.yml](../../docker-compose.load.yml));
  `dev-traffic-smoke` checks neither.
- The keys the root Compose files do not set, read from the files.
