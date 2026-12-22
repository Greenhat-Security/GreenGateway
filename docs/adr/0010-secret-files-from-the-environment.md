# ADR-0010: Secret Files From The Environment

## Status

Proposed

## Context

Settings that name credential material, such as `DATABASE_URL_FILE` and the key files beneath `CONNECTION_SECRETS_ROOT`, take a path. The gateway reads the file through a bounded, permission-checked reader, and the material never enters configuration. [ADR-0007](0007-shared-state-and-ha-modes.md)'s cluster mode depends on this: it refuses a connection string given as an environment variable.

Cloudflare Containers cannot meet that contract. As of December 2026 they pass a container secrets only as environment variables. There is no secret mount, the disk is empty on every start, and `exec()` can write a file only into a container that is already running. So cluster mode, the only mode whose state survives a container replacement there, cannot start.

## Decision

The gateway accepts a set of secret files in one variable, `GATEWAY_SECRET_FILES`, with the directory to write them to in `GATEWAY_SECRET_FILES_DIR`.

1. Before it reads any configuration, it writes each file with mode `0400` in that directory, which must be its own account's and mode `0700`.
2. It then replaces itself, by `exec`, with the same command and neither variable. The process keeps its ID, so a container supervisor sees one process.
3. The new process compiles configuration from settings that name those files. Every reader and check is the one a mounted file gets.

The contract of the settings does not change. There is still no setting that takes a connection string or key, no configuration field, fingerprint, bundle or admin response knows the variable, and a refusal never quotes it.

`gateway healthcheck` ignores both variables, because a container runs it on a schedule with the same environment. Either variable alone, a malformed value, a directory open to another account and a non-Unix host each stop startup.

## Consequences

- A platform without secret mounts can run the features that need secret files.
- The material is in the first process's environment until it starts again, and stays in the platform's own container configuration. Whoever can read that configuration can read the secrets. A mounted file remains the better choice wherever there is one, and the documentation says so.
- The files are on the container's writable disk. They are as protected as the gateway's account is, and they go when the container is replaced.
- Rotation means changing the secret and restarting, as it does for a mounted connection string.
- Forwarding cluster mode's settings through the Cloudflare Worker is separate work. This decision only removes what made it impossible.

## Alternatives considered

- **A `DATABASE_URL` variable.** Rejected: the connection string would stay in the serving process's environment for its lifetime and enter the configuration path, and each keyring would need the same exception.
- **A shell entrypoint that writes the files.** Rejected: the runtime image has no shell, on purpose.
- **One variable for each secret.** Rejected: a keyring holds a changing number of keys, so the gateway would have to read variable names it does not know in advance, which its configuration rules forbid.
- **Fetching the connection string from a secret manager at startup.** Not chosen now: it needs a credential of its own, which has the same delivery problem on this platform.
