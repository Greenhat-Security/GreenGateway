# Security policy

## Report a vulnerability

**Do not open a public issue.** [Report it privately on GitHub](https://github.com/Greenhat-Security/GreenGateway/security/advisories/new), or open the **Security** tab and choose **Report a vulnerability**. There is no security email address.

Please include:

- the version or commit;
- how the gateway is deployed;
- what an attacker could do;
- the smallest safe way to reproduce it.

Leave out real credentials, tokens, private keys, customer data and copies of production databases.

## What happens next

We aim to acknowledge a report within 3 business days and to assess it within 10. Please keep the details private until a fix ships, or for 90 days, whichever comes first. A fix is published with a GitHub security advisory that names the affected and fixed versions, and credits you unless you ask us not to.

## How fast we fix

| Severity | CVSS score | Target for a fixed release |
| --- | --- | --- |
| Critical | 9.0 to 10 | 14 days |
| High | 7.0 to 8.9 | 30 days |
| Medium | 4.0 to 6.9 | 90 days |
| Low | Below 4.0 | The next planned release |

These are calendar days from when we confirm the problem. They are targets of a small project, not a guarantee. If a fix takes longer, we tell you, and share a workaround when a safe one exists. For a flaw in a dependency, the days count from when its own maintainers publish a fix.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Newest release | Yes, in the next release |
| Every earlier release, including 1.0.1, and release candidates | None. Move to the newest release |
| Forks, builds of `main`, and images built from them | None |

The [support policy](SUPPORT.md#which-versions-get-fixes) has the details.

GreenGateway has had no independent security review or penetration test. The maintainers reviewed 2.0.0 against OWASP ASVS 5.0.0, levels 1 and 2, with an AI assistant doing the review, and fixed what it found.

## What is in scope

Everything the gateway does: HTTP and MCP traffic, the admin API and UI, sign-in, policy, outbound connections, Connections and their credentials, TLS, OAuth token exchange, catalog refresh, stored data, the audit log, and the deployment files in this repository.

## What the gateway promises

A way around any of these is a vulnerability:

- **Refused means nothing happened.** A request refused at sign-in, by a role, a rule, a tool policy or an admin permission causes no lookup of a Connection's secrets, and no DNS query, connection or traffic to the API.
- **It connects only where you allowed.** Each destination is checked by host and port, every address it resolves to is checked, and the connection goes to exactly the address that was checked. Redirects and proxy environment variables are off.
- **Credentials come last.** A Connection's TLS material and credentials are read only after that check. The caller's own credentials are removed, and the Connection's are added last.
- **OAuth token addresses are checked separately** and never inherit a Connection's custom CA or client certificate.
- **A changed Connection takes effect on new calls.** Cached connections, catalogs and tokens are tied to the version they came from, so a new call can't reuse the old one's access.
- **Secrets stay inside.** API answers, logs, metrics, errors and audit events never hold secret values, where a secret is stored, raw connection errors, DNS answers or an API's authentication challenges.

[The architecture](docs/architecture.md) has the exact order of checks.

## What it leaves to you

These controls do not make a deployment safe on their own. You still control:

- the host, the process, the settings and who can change them;
- the list of allowed destinations;
- key files, database and key backups;
- your identity provider and the certificates you trust;
- who can read the audit log.

Know these limits:

- Someone with full control of the host or the process can read secrets from memory.
- Credentials written directly into route headers, the older way, are less protected. [Move them to Connections](docs/connections/migration.md).
- With SQLite, Connections are not shared between several gateways. Use [cluster mode](docs/deployment/cluster.md) for that.
- **A policy change does not call back what has started.** A request already allowed, or already sent, is finished under the old policy. New requests use the new one. Plan for this when you revoke access. The tool playground in the admin UI is stricter: it checks permission, policy and Connection again just before it sends.

The [security guide](docs/security-guide.md) has the threats in plain words and a checklist.

## What the security log may contain

Connection events hold IDs, version numbers, the action, a reason or outcome from a fixed list, times and counts. They must never hold:

- secret values, or a secret's ID where that would reveal what it is used for;
- the environment variable, file, key ID or path a secret comes from;
- encrypted values, nonces, access or refresh tokens, authorization or cookie headers;
- certificates or private keys;
- tool arguments or results, or addresses with their query string;
- resolved addresses, DNS answers, raw errors, or an API's response body or challenge.

If you find one there, report it.

## Threat models

[ADR-0005](docs/adr/0005-production-proxy-data-plane.md) covers traffic, and [ADR-0006](docs/adr/0006-first-class-connections-and-credentials.md) covers Connections and credentials.
