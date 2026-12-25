# Security guide

What GreenGateway protects against, what it leaves to you, and a checklist before you rely on it.

For keys, algorithms and stored data, see the [security inventory](security-inventory.md). To report a vulnerability, see the [security policy](../SECURITY.md).

## What it protects against

| Threat | What the gateway does |
| --- | --- |
| A caller without a valid identity | Checks each token's signature, issuer, audience and expiry. Refuses the request if it can't check |
| A caller who does too much | Applies the policy to every request and tool call. With `default_action` set to `deny`, what you did not allow is refused |
| An agent that finds more tools than it should | Lists only the tools its role may call, and checks again on every call |
| A path that two servers read differently | Refuses encoded characters, `;`, backslashes, and empty or `..` segments in paths |
| An upstream credential that leaks | Keeps it in the gateway. Never returns it from an API, logs it or sends it to a caller |
| A caller's token reaching the API behind | Removes it before the request goes on |
| A request steered to an internal address | Connects only to hosts named in the configuration, checks every address they resolve to, and follows no redirects |
| An action nobody can trace | Stores each sign-in and policy decision before the request goes on |
| A bad or hostile policy change | Keeps every version published through the admin API with its author, and can require a second person |
| Too many requests | Limits the rate for each client address, and for each identity if the policy says so |

## What it does not do

- **It is not a web application firewall.** It does not look for attacks such as SQL injection or cross-site scripting inside requests.
- **It does not read prompts or model output.** It controls which tool an agent may call, not whether the call is a good idea. An agent tricked into a permitted call is still permitted.
- **It does not replace your API's own checks.** It can say "this role may read orders". It cannot say "this customer may read only their own orders".
- **It does not protect against its own host.** Whoever controls the machine, its environment or its files controls the gateway.
- **It does not issue identities.** Your identity provider decides who holds which role. If it is wrong, so is the gateway.
- **It does not stop large floods.** There is no limit on open connections. Put a load balancer or CDN in front of a public gateway.
- **It does not call back a request that has started.** A new policy applies to the next request.

## Trust boundaries

1. **Callers** are never trusted. Their identity headers and forwarding headers are ignored, unless they come from a proxy you named.
2. **Your identity provider** is trusted for identities and roles, within the issuer and audience you configured.
3. **Administrators** are trusted within their permissions. `*` is everything.
4. **APIs and MCP servers behind the gateway** are not trusted with callers' tokens. Their answers do reach the caller.
5. **The host, its files and the database** are fully trusted.

[ADR-0005](adr/0005-production-proxy-data-plane.md), [ADR-0006](adr/0006-first-class-connections-and-credentials.md) and the [Policy Studio threat summary](policy-studio-threats.md) hold the detailed threat models.

## Before you rely on it

The **Setup Center** in the admin UI checks several of these for you.

**Network**

- [ ] Callers cannot reach the API except through the gateway.
- [ ] Callers use HTTPS, and `GATEWAY_PUBLIC_URL` is the `https` address.
- [ ] `/metrics` is not public. It needs no sign-in.
- [ ] The admin UI is not public, or you have accepted that it is. [`ADMIN_LISTEN_ADDR`](configuration.md#admin_listen_addr) gives it a port of its own.
- [ ] `EGRESS_DENY_PRIVATE_IPS` is `true`, unless your APIs have private addresses.
- [ ] Behind a proxy, `TRUSTED_PROXY_CIDRS` lists only that proxy.

**Identity**

- [ ] `AUTH_MODE` is `required`.
- [ ] Every provider has an `issuer` and an `audience` of its own.
- [ ] Administrators sign in with SSO, and your provider asks them for a second factor.
- [ ] Token lifetimes are short. The gateway accepts a token for up to 60 seconds after it expires.
- [ ] People who leave are disabled at the identity provider, and their admin sessions are ended under **Identities**.

**Policy**

- [ ] `default_action` is `deny` and `enforcement_mode` is `enforce`.
- [ ] Only a few people hold `*`.
- [ ] Each service and agent has its own identity and the smallest role that works.
- [ ] A second person approves policy changes: [`POLICY_APPROVAL_REQUIRED=true`](configuration.md#policy_approval_required).

**Records and recovery**

- [ ] `AUDIT_DURABILITY` is `required`, and events are [shipped elsewhere](audit-and-siem.md). A single gateway can also [show that its log was changed](audit-and-siem.md#tamper-evident-audit-log).
- [ ] [Alerts](deployment/operational-alerts.md) reach someone.
- [ ] You have restored a backup once ([one host](protect-an-api.md#back-it-up), [cluster](deployment/backup-and-recovery.md)).
- [ ] You know [how to get back in](deployment/recovery-and-lockout.md) when locked out.

**Release**

- [ ] The image is pinned by digest.
- [ ] Someone watches the [releases](https://github.com/Greenhat-Security/GreenGateway/releases) for security fixes.
- [ ] You have tested the version with your own traffic. The [qualification guide](deployment/qualification.md) has a kit.

## If something goes wrong

| Situation | First step |
| --- | --- |
| A service token leaked | **Tokens**, then **Revoke** |
| A person's account was taken over | Disable them at the identity provider, then end their sessions under **Identities** |
| A bad policy is live | **History**, then roll back |
| An agent misbehaves | Add a deny rule for its identity under **Rules** |
| An upstream credential leaked | Change it at the API, then update the Connection's secret |

The [incident runbook](deployment/operational-alerts.md#security-incident) goes further.
