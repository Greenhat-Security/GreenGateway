# Contributing to GreenGateway

GreenGateway is an open-source, self-hosted universal MCP and API gateway. The project is still early, so contributions may involve documentation, governance, repository scaffolding, and architecture work before the main implementation is fully present.

## Development Setup

GreenGateway is a Rust workspace built with Cargo and now includes a separate Vite + React + TypeScript admin UI in `admin-ui/`. Local builds require the exact Rust, Node.js and npm versions declared in `build-tools.json` on `PATH`. Rustup reads `rust-toolchain.toml`; install Node from `.node-version` and verify npm against `.npm-version`. The gateway build and npm engine checks reject drift. See [the tool update procedure](docs/deployment/dependency-controls.md#executable-build-tool-contract).

As the codebase lands, the standard local workflow is expected to be:

```sh
cargo build --workspace
cargo test --workspace
cargo fmt --check
cargo clippy --workspace -- -D warnings
```

The Cargo build for `gateway` runs the reviewed npm installer (`scripts/npm-script-policy.mjs`) and `npm run build` in `admin-ui/` so the Rust binary embeds the production UI assets. For frontend hot reload, run two terminals:

```sh
AUDIT_SQLITE_PATH=target/dev-audit.sqlite cargo run
```

```sh
cd admin-ui
node ../scripts/npm-script-policy.mjs install admin-ui
npm run dev
```

Open `http://127.0.0.1:5173/admin/`. The Vite dev server proxies `/v1/admin` requests to `http://127.0.0.1:8080` by default; set `GREENGATEWAY_BACKEND_URL` when the backend is listening elsewhere.

### PostgreSQL-gated tests

Tests that need PostgreSQL skip unless `GATEWAY_TEST_POSTGRES_URL_FILE` names a file holding the DSN of a privileged role on a disposable PostgreSQL 16; the harness creates and drops a database of its own per test. CI's `postgres-foundation-pg` shard runs the whole suite that way, over loopback plaintext under the `loopback-dev` exception:

```sh
docker run -d --name greengateway-test-pg -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=greengateway_ci -e POSTGRES_DB=greengateway_ci \
  -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16
printf 'postgres://greengateway_ci@127.0.0.1:5432/greengateway_ci\n' > target/database-url
chmod 0600 target/database-url
GATEWAY_TEST_POSTGRES_URL_FILE="$PWD/target/database-url" cargo test -p gateway --locked
```

The `postgres-foundation-tls` shard runs the authority-evidence suites again against a server that accepts only TLS. Setting `GATEWAY_TEST_POSTGRES_TLS_CA_FILE` to the PEM bundle that server's certificate chains to makes the harness (`storage::postgres::test_support`) connect in `verify` mode through the gateway's own connector, and makes a missing DSN locator a failure instead of a skip. To reproduce the shard, run its `Generate a throwaway CA and server certificate` and `Start PostgreSQL with TLS required` steps from `.github/workflows/ci.yml` with `RUNNER_TEMP` set to a scratch directory, point `GATEWAY_TEST_POSTGRES_URL_FILE` at the DSN above and `GATEWAY_TEST_POSTGRES_TLS_CA_FILE` at `$RUNNER_TEMP/pg-tls/ca.crt`, and run its test step's `cargo test` with the same suite filters. Only those suites take the TLS locator into account; the other PostgreSQL tests still connect in plaintext and fail against a TLS-only server.

For the two-replica release gate, set `GATEWAY_TEST_HA_GATE=1` as well as
`GATEWAY_TEST_POSTGRES_URL_FILE`. Use a disposable loopback PostgreSQL server
and a maintenance role allowed to create databases and roles. The harness
assigns a new password to each test's restricted runtime role, so it also
works with SCRAM authentication. Keep the maintenance DSN in the private
locator file.

## Picking Up Work

Project work is tracked in GitHub issues. Each feature area has an issue, and each checklist item in that issue is intended to be sized as one pull request.

Start with the [roadmap after 2.0](https://github.com/Greenhat-Security/GreenGateway/issues/1084). For an idea that has no issue yet, ask in [Discussions](https://github.com/Greenhat-Security/GreenGateway/discussions) first. The [first roadmap](https://github.com/Greenhat-Security/GreenGateway/issues/44) is finished.

When an issue has a checklist, choose one item and keep the pull request focused on that item.

## Pull Request Conventions

Pull requests should be small, focused, and tied to one checklist item. The pull request description should reference the issue it belongs to, for example:

```text
Part of #12
```

Use clear commit messages. Commit subjects should be written in the imperative mood, such as:

```text
Add gateway configuration schema
Document egress policy model
Fix audit event serialization
```

## Contribution Rights

Outside contributions may require a Contributor License Agreement or written
confirmation that the project owner has the right to use and relicense the
contribution. By submitting a contribution, you agree to provide any requested
confirmation before the contribution is accepted.

## Commit Style

GreenGateway does not require a fixed commit message format beyond clarity.

Prefer an imperative subject line. Add a commit body when the reason for the change is not obvious from the diff, especially when documenting tradeoffs, compatibility decisions, or security implications.

## Review Expectations

Pull requests are reviewed before merge.

Security-relevant changes receive extra scrutiny because GreenGateway is a security product. This includes changes touching authentication, RBAC, egress controls, audit behavior, secrets handling, policy evaluation, and similar areas.

## Code of Conduct

Contributors are expected to follow the project Code of Conduct:

[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## Security Issues

Do not open a public GitHub issue for a suspected security vulnerability.

Follow the project security policy instead:

[SECURITY.md](SECURITY.md)
