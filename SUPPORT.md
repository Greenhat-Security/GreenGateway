# Support

GreenGateway is an open source project. Help is free and best effort. There is no paid support, no service level agreement and no promised reply time.

| You want to | Go to |
| --- | --- |
| Learn how something works | The [documentation](docs/README.md) |
| Ask how to set something up or use it | [GitHub Discussions](https://github.com/Greenhat-Security/GreenGateway/discussions) |
| Fix a sign-in problem | [Your first sign-in token](docs/first-token.md) or [locked out?](docs/deployment/recovery-and-lockout.md) |
| Move to another version, or go back | [Upgrade and roll back](docs/upgrade.md) |
| Report a bug or ask for a feature | [Open an issue](https://github.com/Greenhat-Security/GreenGateway/issues/new/choose) |
| Report a security problem | [Report it privately](https://github.com/Greenhat-Security/GreenGateway/security/advisories/new). Do not open an issue. See the [security policy](SECURITY.md) |

## Which versions get fixes

Only the newest release gets fixes. Support for a release ends the day the next one ships, also when the next one is a major version.

| Version | Fixes | Until |
| --- | --- | --- |
| Newest release | Bug and security fixes | The next release ships |
| Every earlier release, including 1.0.1 | None | Already ended |

- **A fix comes in a new release.** It is not added to older ones, so getting a security fix means upgrading to the newest release. The release notes say when a release contains one.
- **Pin a release by its image digest.** The `latest` image tag follows development on `main` and is not a supported release.
- Release candidates, builds of `main`, forks and modified builds are not supported.

The [security policy](SECURITY.md#how-fast-we-fix) has the fix times for security problems.

## What is supported

The published container image, in the setups the project tests:

| Area | Supported | Not supported |
| --- | --- | --- |
| Gateway | The official image on Linux, 64-bit Intel or AMD | Arm images, and images built from modified source |
| One gateway | With storage that survives a restart | Several gateways sharing one SQLite store |
| Several gateways | Cluster mode on PostgreSQL 16, within the [documented guarantees](docs/deployment/postgres.md#supported-cluster-operation) | Several regions, several primary databases, automatic database failover |
| Upstream services | HTTP APIs and streamable-HTTP MCP servers | Other kinds of upstream |
| Tenants | One organization per deployment | Several tenants in one deployment |
| Cloudflare | Evaluation, until its production setup is qualified | Production use with data that must last |
| `ggctl` | Bug reports, while it is labelled alpha | The version and fix-time promises on this page |

A feature that the documentation calls alpha or experimental can change in any release and has no fix-time promise. Security reports about it are still welcome.

You remain responsible for your identity provider, TLS certificates, secrets, database, backups, monitoring and access policy.

## Upgrades and breaking changes

Version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html): patches fix, minor versions add, and only major versions break.

- **What is kept stable:** documented settings, the versioned admin API, policy documents and stored data.
- **Removals:** the changelog marks a feature as deprecated at least 90 days before a major version removes it.
- **Security exception:** a fix may tighten unsafe behaviour in any release. The release notes say so first.
- **Patch releases** do not change the database structure unless a security fix requires it.
- **Minor releases** may need a short planned outage in cluster mode. The [upgrade matrix](docs/deployment/postgres.md#the-supported-matrix) says which versions can run side by side.
- **Going back:** some upgrades cannot be reversed without restoring a backup. Take one before every upgrade.

## What to put in a bug report

- The version, from **Status** in the admin UI, or the image digest.
- How the gateway is deployed.
- What you did, what you expected and what happened.
- The `X-Request-Id` of one affected response, and the event it leads to in **Logs**.

Remove passwords, tokens, keys, personal data and internal addresses before you post. Issues are public.
