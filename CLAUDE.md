# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Read AGENTS.md first

[`AGENTS.md`](AGENTS.md) is the orientation doc and the source of truth for conventions, the
CI command set, the fail-closed rules, and the AI-agent guardrails. It also carries the five
repository facts that each cost a red CI run to discover: the exact build-tool pins,
`gateway/build.rs` enforcing the Node/npm contract, the missing lib target, the two
fail-closed policy gates, and secret scanning over the whole history. This file does not
duplicate it — it holds only what AGENTS.md does not cover.

## What this is

GreenGateway is an open-source (**Apache-2.0**), self-hosted security gateway for APIs, MCP
servers, and AI-agent traffic, written in Rust (axum). Version **2.0.0** is generally available, and `SUPPORT.md` says what is supported.
The roadmap to 2.0 has landed: `gateway/src/middleware/`
already ships `auth.rs`, `bearer.rs`, `rbac.rs`, `decision.rs`, `observation.rs`, `csrf.rs`,
`headers.rs`, `rate_limit.rs` and `validate.rs`, and `gateway/src/` carries the full `admin_*`
control-plane surface. Check the tree before assuming a capability is missing.

Work is tracked in GitHub issues; the roadmap after 2.0 is **issue #1084**, and #44, now closed,
covers the phases before it. One checklist item per PR, and the description says `Part of #N`.

## Workspace shape

The Cargo workspace has three members (`Cargo.toml`: `members = ["gateway", "gateway-config",
"ggctl"]`): the `gateway` binary, the `ggctl` operator CLI, and `gateway-config`, the
configuration contracts the two share. Alongside them, `admin-ui/` is a Node front end that
**`gateway/build.rs` builds on every Rust compile, with no skip flag**, against the Node and
npm versions pinned in `build-tools.json`. A Node even a patch version off fails the build
before any Rust compiles. Do not invent crate or module names ahead of their issues.

Design decisions live in `docs/adr/` — twelve ADRs, not two. `0001` (HTTP upstreams only) and
`0002` (single-tenant per deployment) still bound the scope; `0003`–`0007` cover the admin-UI
stack, Policy Studio authority and evidence, the production proxy data plane, first-class
connections and credentials, and shared state / HA modes with the PostgreSQL trust boundary.
`0008` covers setup, `ggctl` and configuration bundles; the guides, not the ADR,
say what has shipped. `0009` covers shared admin sessions in cluster mode, `0010` secret files
from the environment, `0011` the optional tamper-evident audit log of a single gateway, and `0012` percent-encoded request paths as an option per route. Read them before proposing a design; new scope of that shape needs a new ADR.

`docs/architecture.md` is the authoritative request-lifecycle design, and
`docs/architecture/application-modules.md` maps the gateway's application modules and where
their tests live.

## Config drift is a test failure

`gateway/tests/env_example.rs` scans `gateway/src` for env-var reads and asserts the set
matches `.env.example` **in both directions** — a var read but undocumented fails, and so does
a var documented but no longer read. Adding, renaming or removing an env var means editing
`.env.example` in the same change. A second test forbids hardcoding `AUTH_EXEMPT_PATHS` and
`RBAC_EXEMPT_PATHS` there.
