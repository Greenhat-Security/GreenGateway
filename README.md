<p align="center">
  <img src="docs/images/gg-cover.png" alt="GreenGateway: a self-hosted control plane for APIs and MCP servers" width="900">
</p>

<h1 align="center">GreenGateway</h1>

<p align="center">
  <a href="https://github.com/Greenhat-Security/GreenGateway/releases"><img src="https://img.shields.io/github/v/release/Greenhat-Security/GreenGateway?filter=v*&label=release" alt="Latest release"></a>
  <a href="https://github.com/Greenhat-Security/GreenGateway/actions/workflows/ci.yml?query=branch%3Amain"><img src="https://github.com/Greenhat-Security/GreenGateway/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0 license"></a>
</p>

<p align="center">
  An open-source security gateway for APIs, MCP servers and AI agents.<br>
  See who calls what, decide who may, and test every rule on real traffic before it blocks anyone.
</p>

<p align="center">
  <b>GreenGateway 2.0 is here.</b> <a href="docs/whats-new.md">See what is new</a> or <a href="docs/upgrade.md">upgrade from 1.0.1</a>.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/protect-an-api.md">Protect your API</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="https://github.com/Greenhat-Security/GreenGateway/discussions">Discussions</a>
</p>

GreenGateway decides **who may call what**. It is not a web application firewall: it does not look for attacks such as SQL injection inside requests. Keep yours in front of it.

## Quick start

You need [Docker](https://docs.docker.com/get-started/get-docker/) and Node.js 20 or newer.

```sh
npx ai-gg
```

On Windows, use Command Prompt, or `npx.cmd ai-gg` in PowerShell.

This starts the gateway in front of a sample orders API and calls it the way an AI agent would. The agent may read orders. It may not delete or refund them:

```text
Calls made with the "agent" role:

  allowed  GET /orders/1042         HTTP 200
  blocked  DELETE /orders/1042      HTTP 403
  allowed  MCP tool lookup_order    HTTP 200
  blocked  MCP tool refund_order    MCP error -32001
```

The last lines are a sign-in token. Open **http://localhost:8080/admin**, paste it, and you will find those four calls under **Logs**. The whole policy is one short file, [`dev/quickstart/policy.json`](dev/quickstart/policy.json).

> **Next: [put it in front of your own API](docs/protect-an-api.md)**, or [connect an AI agent](docs/mcp-for-agents.md).

Remove everything with `npx ai-gg remove`.

<details>
<summary>From a copy of the repository: without Node.js, or to follow the guides</summary>

The guides use commands that start with `docker compose -f docker-compose.quickstart.yml`. Run them in the repository. They work on the same gateway and data as `npx ai-gg`.

```sh
git clone https://github.com/Greenhat-Security/GreenGateway.git
cd GreenGateway
docker compose -f docker-compose.quickstart.yml run --rm demo
```

Remove everything with `docker compose -f docker-compose.quickstart.yml down --volumes`.

</details>

## What can you do with GreenGateway?

- **Control what AI agents can do.** Decide which role may [list and call each MCP tool](docs/mcp-for-agents.md), and turn an [OpenAPI document into tools](docs/connections/openapi-catalogs.md) without writing a server.
- **Protect APIs you can't change.** Add sign-in through [your identity provider](docs/auth/README.md), roles and [access rules](docs/policy.md) in front of any HTTP or [gRPC](docs/deployment/grpc.md) service.
- **Roll out rules without breaking anyone.** Preview a rule against past traffic, run it in shadow mode to record what it would have blocked, then enforce it. Each rule can carry [a name, a reason and an owner](docs/policy.md#examples).
- **Answer "who did that?"** Every request, decision and policy change is [recorded](docs/audit-and-siem.md) with the caller's identity. Search it, export it or send it to your SIEM. A single gateway can also [show whether its log was changed](docs/audit-and-siem.md#tamper-evident-audit-log).
- **Keep credentials away from callers.** The gateway [holds the upstream secrets](docs/connections/one-credential-per-api.md), adds them on the way out, and refuses destinations you have not allowed.
- **Review policy like code.** Compare versions in plain words, roll back, [require a second approver](docs/configuration.md#policy_approval_required), or [keep it all in Git](docs/gitops.md).
- **Prepare an access review.** See what each role may do and who used it, and [download both](docs/compliance.md#collect-evidence) for your auditor.

See where traffic goes and which rules cover it:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/dashboard-dark.png">
  <img src="docs/images/readme/dashboard-light.png" alt="The dashboard: requests by destination, with their methods and how many a rule covers" width="800">
</picture>

Write a rule and see which past requests it would have matched, before you save it:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/rule-editor-dark.png">
  <img src="docs/images/readme/rule-editor-light.png" alt="The rule editor: a name, reason and owner for the new rule, beside the past requests it matches" width="800">
</picture>

Find the tool call that was refused, and why:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/logs-dark.png">
  <img src="docs/images/readme/logs-light.png" alt="The Logs page: who was refused, how often, and the reason for one refused tool call" width="800">
</picture>

## How it works

```mermaid
flowchart LR
  C["People, services<br>and AI agents"] --> G
  subgraph G["GreenGateway"]
    direction LR
    A["Who is it?<br>token, session<br>or certificate"] --> P["May they?<br>roles, routes<br>and rules"] --> E["Where to?<br>allowed hosts,<br>stored credentials"]
  end
  E --> U["Your APIs and<br>MCP servers"]
  G --> L[("Audit log")]
```

It is one Rust binary with the admin UI built in. By default, a request waits until its authentication and authorization records are stored. If they can't be stored, the request is refused. [Read the architecture](docs/architecture.md).

## Deploy

| Where | Good for | Start here |
| --- | --- | --- |
| Docker, one host | A pilot, a team, an internal API | [Protect your API](docs/protect-an-api.md) |
| Kubernetes | One replica in your cluster | [Example manifests](deploy/kubernetes/README.md) |
| Several replicas with PostgreSQL 16 | High availability | [Run several replicas](docs/deployment/cluster.md) |
| Cloudflare Containers | A hosted evaluation. Its disk is temporary, so records do not survive a restart | [Cloudflare guide](docs/deployment/cloudflare.md) |

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Greenhat-Security/GreenGateway)

Images are published for `linux/amd64` at `ghcr.io/greenhat-security/greengateway`. In production, pin the digest given with each [release](https://github.com/Greenhat-Security/GreenGateway/releases), not a tag, and [verify the image](docs/verify-an-image.md).

The optional command-line tool, [`ggctl`](docs/ggctl.md), checks, compares and rolls back configuration. It is in alpha.

## Why GreenGateway?

- **One policy for APIs and agents.** An HTTP call and an MCP tool call go through the same identities, roles and audit log.
- **Traffic first, rules second.** It learns which endpoints exist and who uses them, so you write rules from evidence.
- **Yours to run.** It runs on your own machines and stores its records in SQLite or your PostgreSQL. There is no hosted control plane.
- **Honest about its limits.** The [security guide](docs/security-guide.md) says what the gateway does not protect against.

**It may not be for you.** For developer portals, plugin marketplaces or API monetization, use a full API management platform such as Kong. For routing between model providers or counting tokens, use an LLM gateway. GreenGateway does not inspect prompts or model output.

## Project status

**GreenGateway 2.0.0 is generally available.** Only the newest release gets fixes. The [support policy](SUPPORT.md) says what is supported, and the [security policy](SECURITY.md#how-fast-we-fix) how fast we aim to fix a vulnerability. There is no paid support or SLA.

- **Coming from an older version?** Follow the [upgrade guide](docs/upgrade.md).
- **This page describes `main`,** which can be ahead of the newest [release](https://github.com/Greenhat-Security/GreenGateway/releases).
- **Start beside your existing controls.** Use shadow mode and your own traffic before you rely on the gateway. The [security guide](docs/security-guide.md) has a checklist.
- **No outside review yet.** The project reviewed the code against OWASP ASVS, but no independent security firm has tested it.
- **What comes next** is in the [roadmap](https://github.com/Greenhat-Security/GreenGateway/issues/1084).
- A page that says "alpha" at the top describes a part whose format may still change.

## Contributing

We welcome issues, docs, examples and code. Start with the [contributing guide](CONTRIBUTING.md) and the [architecture](docs/architecture.md). To run the gateway from source:

```sh
cargo build --workspace   # needs the Rust and Node.js versions in build-tools.json
AUDIT_SQLITE_PATH=target/dev-audit.sqlite cargo run -p gateway
```

**Need help?** See [where to ask](SUPPORT.md), the [documentation](docs/README.md) or the [glossary](docs/glossary.md).

**Found a vulnerability?** Please [report it privately](https://github.com/Greenhat-Security/GreenGateway/security/advisories/new), not in an issue. See the [security policy](SECURITY.md).

## License

[Apache 2.0](LICENSE), with [third-party packages](THIRD_PARTY_LICENSES.md) under their own licenses. Built by [Greenhat Security](https://github.com/Greenhat-Security).
