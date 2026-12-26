# GreenGateway documentation

New here? Run the [quick start](../README.md#quick-start), then follow **Get started** from top to bottom.

> **Something described here is missing in your gateway?** These pages describe the code on `main`, which can be ahead of the published image. See [what is new in 2.0.0-rc.4](whats-new.md), or read [the docs of 2.0.0-rc.4](https://github.com/Greenhat-Security/GreenGateway/tree/v2.0.0-rc.4/docs).

## Get started

| Guide | What you get |
| --- | --- |
| [Protect your API](protect-an-api.md) | The gateway in front of one of your APIs, with your sign-in, in an afternoon |
| [Your first sign-in token](first-token.md) | Into the admin UI |
| [Writing a policy](policy.md) | Roles, routes and rules, and which one decides |
| [Run it in staging](staging.md) | The five alerts to set, what a `503` means, and how to get back in |
| [MCP for agent developers](mcp-for-agents.md) | An agent that lists and calls tools, and knows every way it can be refused |
| [Give a service or CI job a credential](service-credentials.md) | A token with one role and an end date |

## I am a…

- **Showing this to someone:** [a ten-minute demo](demo-script.md)
- **Security engineer:** [security guide](security-guide.md), [security inventory](security-inventory.md), [writing a policy](policy.md), [Policy Studio](policy-studio-guide.md)
- **Analyst or SOC:** [audit log and SIEM](audit-and-siem.md), [alerts and first response](deployment/operational-alerts.md)
- **Compliance lead:** [compliance guide](compliance.md), [policy evidence packages](policy-evidence.md)
- **Platform engineer:** [run it in staging](staging.md), [choose a deployment](#choose-a-deployment), [settings](configuration.md), [`ggctl`](ggctl.md)
- **Agent developer:** [MCP for agent developers](mcp-for-agents.md), [MCP client setup](mcp-clients.md)

## I am looking for…

- **What a word means:** [glossary](glossary.md)
- **What a code means:** [audit events](reference/audit-events.md#every-event) · [permissions](reference/permissions.md) · [why an agent was refused](mcp-for-agents.md) · [why a sign-in failed](reference/audit-events.md#sign-in) · [readiness reasons](deployment/operational-alerts.md#readiness-diagnosis) · [`ggctl` messages](ggctl.md#diagnostics)
- **What a setting does:** [every setting](configuration.md)
- **How to run it:** [deployment and operations](deployment/README.md)

## Choose a deployment

| | One host | Cluster | Cloudflare |
| --- | --- | --- | --- |
| **Use it for** | A pilot or one team | High availability | A hosted evaluation |
| **Stores its records in** | SQLite files on a volume | PostgreSQL 16 that you run | The container's temporary disk |
| **When a gateway stops** | Traffic stops | Another replica serves | Traffic stops, and records are lost |
| **[Upgrades](upgrade.md)** | A short restart | One replica at a time. Some releases change the database and need every replica stopped; the changelog says so | Deploy again |
| **Start with** | [Protect your API](protect-an-api.md) | [Run several replicas](deployment/cluster.md) | [Cloudflare guide](deployment/cloudflare.md) |

You can start on one host and [move to a cluster](deployment/cutover.md) later.

## Guides

**Identity:** [Keycloak](auth/keycloak.md) · [Auth0](auth/auth0.md) · [Microsoft Entra ID](auth/entra-id.md) · [Okta](auth/okta.md)

**Upstreams and tools:** [Connections in the admin UI](connections/admin-guide.md) · [one credential per API](connections/one-credential-per-api.md) · [running Connections in production](connections/operator-guide.md) · [calling an API as each user](connections/per-caller-credentials.md) ([signed assertions](connections/caller-assertions.md), [token exchange](connections/delegated-tokens.md), [Google](connections/google-delegation.md)) · [turning API documents into tools](connections/openapi-catalogs.md) · [gRPC](deployment/grpc.md) · [pools, retries and health checks](deployment/production-data-plane.md) · [secrets from Vault](secrets/vault-kv-v2.md)

**Policy changes:** [Policy Studio](policy-studio-guide.md) · [tests](policy-tests.md) · [simulation](policy-simulation.md) · [replay on past traffic](policy-replay.md) · [analysis](policy-analysis.md) · [moving to policy v1](policy-migration.md)

**Configuration as files:** [what a bundle is](configuration-bundles.md) · [move to one](moving-to-a-bundle.md) · [keep it in Git](gitops.md) · [roll it out](deployment/bundle-rollouts.md) · [Setup Center](setup-center.md)

**Operations** ([all pages, by task](deployment/README.md))**:** [upgrade and roll back](upgrade.md) · [run several replicas](deployment/cluster.md) · [upgrade a cluster](deployment/upgrade-cluster.md) · [PostgreSQL in depth](deployment/postgres.md) · [back up one host](standalone-backup.md) · [back up a cluster](deployment/backup-and-recovery.md) · [locked out?](deployment/recovery-and-lockout.md) · [alerts](deployment/operational-alerts.md) · [database TLS](deployment/tls.md) · [pool sizing](deployment/pool-sizing.md) · [failover](deployment/failover.md) · [test before go-live](deployment/qualification.md) · [verify an image](verify-an-image.md)

## Reference

**Settings:** [every setting](configuration.md) · [settings catalog](configuration-catalog.md) · [upstream routes](reference/upstream-routes.md) · [authentication providers](reference/auth-providers.md) · [policy file](reference/policy-file.md) · [tools file](reference/tools-file.md) · [secret providers](reference/secret-providers.md) · [paths the gateway keeps](reference/gateway-paths.md) · [admin permissions](reference/permissions.md)

**Admin API:** [overview](admin-api.md) · [policy](reference/policy-api.md) · [drafts](reference/policy-drafts-api.md) · [traffic and suggestions](reference/traffic-api.md) · [schema checks](reference/schema-checks.md) · [audit and events](reference/audit-api.md) · [what each audit event contains](reference/audit-events.md) · [identities](reference/identities-api.md) · [service tokens](reference/service-tokens-api.md) · [Connections](reference/connections-api.md) · [configuration and setup](reference/configuration-api.md) · [cluster status](reference/cluster-status-api.md) · [sign-in sessions](reference/admin-sessions.md) · [idempotency keys](reference/idempotency-keys.md)

**Everything else:** [`ggctl` commands](ggctl.md) · [configuration events](configuration-events.md) · [how Connections authenticate](reference/connection-authentication.md) · [Policy Studio details](reference/policy-studio.md) · [JSON schemas](schemas/) · [example files](examples/)

## How it is built

For contributors: [architecture](architecture.md) · [decision records](adr/README.md) · [application modules](architecture/application-modules.md) · [cluster state model](architecture/ha-state-model.md) · [security test coverage](testing/security-coverage.md) · [cluster test evidence](deployment/cluster-evidence.md) · [alert acceptance](testing/issue-440-acceptance.md) · [releasing](RELEASING.md)
