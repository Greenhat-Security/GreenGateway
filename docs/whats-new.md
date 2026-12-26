# What's new since 2.0.0-rc.3

The published image is 2.0.0-rc.3. These docs describe the code on `main`, which has what is listed here and that image does not. A gateway you [build from `main`](../README.md#contributing) has all of it, although **Status** still says 2.0.0-rc.3.

To read the docs of the published version instead, open the repository at the tag [`v2.0.0-rc.3`](https://github.com/Greenhat-Security/GreenGateway/tree/v2.0.0-rc.3/docs).

## Before you upgrade

Two things behave differently:

- **A shadow rule no longer lets a request through.** Check each one [before you upgrade](upgrade.md#shadow-rules-after-200-rc3).
- **The gateway makes every request ID itself.** A client that sent its own `X-Request-Id` and looked for it later must read the ID from the response, or search by [`client_request_id`](audit-and-siem.md#one-event).

The database doesn't change, so a cluster needs no migration.

## New

| Area | What you get |
| --- | --- |
| **Policy** | [Names, reasons and owners on rules](policy.md#examples), and deny rules that [ignore upper and lower case](policy.md#things-that-surprise-people) |
| **Rule editor** | A confirmation in plain words before a rule goes live, and warnings about rules that would do nothing |
| **Policy Studio** | [A simple view](policy-studio-guide.md) with editing and simulation. **Show all tools** has the rest |
| **Paths** | Routes that accept [spaces, accents and escaped `@`](reference/upstream-routes.md#paths-with-encoded-characters) |
| **Audit log** | A [tamper-evident log](audit-and-siem.md#tamper-evident-audit-log) for a single gateway, what a policy change [opened up](reference/audit-events.md#what-a-policy-change-did), and [new filters](audit-and-siem.md#with-the-api) |
| **Logs page** | A sentence that explains each event, a summary of refusals, one row per request, and searches you can share as a link |
| **Access reviews** | A **Roles** page, the roles each identity last used, and [CSV downloads](compliance.md#collect-evidence) of roles, identities, tokens and history |
| **History** | What each version changed and who approved it, and edits made directly to the policy file |
| **Status** | Whether a second approver is required, how long events are kept, and which upstream pools take traffic |
| **Tokens** | An expiry 90 days from today by default, and a warning about a scope that no role, rule or tool names |
| **Monitoring** | [Metrics](deployment/operational-alerts.md) for error rate, latency, readiness, upstream health and policy reloads, and two alerts: `GreenGatewayNotReady` and `GreenGatewayServerErrors` |
| **OpenAPI import** | A warning about [parameters a tool can't send](connections/openapi-catalogs.md#parameters-a-tool-cannot-send), before you register it |
| **Health checks** | An API with a [health check](reference/upstream-routes.md#health-checks) takes traffic after its first good check, not about ten seconds after a start |
| **Callers** | `Retry-After` on a `429`, the reason on a path refused with `unsafe_path`, and the needed scope on a `401` from `/mcp` |

The [changelog](../CHANGELOG.md) has every change, with the details.
