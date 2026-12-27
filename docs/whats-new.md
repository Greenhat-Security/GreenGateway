# What's new in 2.0.0

This is what 2.0.0 adds to 1.0.1. These docs describe the code on `main`, which can be ahead of the published image.

To read the docs of a published version instead, open the repository at its tag, such as [`v2.0.0`](https://github.com/Greenhat-Security/GreenGateway/tree/v2.0.0/docs).

## Before you upgrade

**From 1.0.1:** a gateway needs [a few preparations](upgrade.md#coming-from-101) before it starts. Your policy, audit log and tokens carry over.

## New since 1.0.1

| Area | What you get |
| --- | --- |
| **Admin UI** | A new design for desktop and phone, and a [sign-in that lasts](first-token.md) after a reload |
| **Setup** | [`ggctl`](ggctl.md), a command-line tool that checks settings and writes deployment files |
| **Policy Studio** | [Drafts, tests, simulation](policy-studio-guide.md) and, if you want it, [a second approver](configuration.md#policy_approval_required) |
| **Several gateways** | [Cluster mode](deployment/postgres.md) on PostgreSQL |
| **Connections** | [Upstream services and their credentials](connections/operator-guide.md) in one place |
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
| **Calls the gateway makes** | A [`User-Agent`](connections/operator-guide.md#tests-and-catalog-refreshes), so APIs that insist on one, such as GitHub's, accept them |

## If you come from a release candidate

**From 2.0.0-rc.5:** one fix. A shadow rule that reads a tool's arguments no longer hides that tool from `tools/list`.

**From 2.0.0-rc.4,** two more things behave differently:

- **A deny rule covers its path with or without a final slash.** One for `/orders` now refuses `/orders/` too. If callers need the other spelling, add an allow rule [before you upgrade](upgrade.md#deny-rules-and-final-slashes-after-200-rc4).
- **`ggctl validate --env` can fail on a misspelt setting.** It is a warning, and an error with [`--strict`](ggctl.md#validate). A check in your CI can go red until you fix the line.

Some admin pages also have new names: Rulebase is now **Rules**, Builder is **Rule editor**, Log explorer is **Logs**, Live tail is **Live**, Traffic inventory is **Traffic**, Policy history is **History** and Identity directory is **Identities**. Their addresses are the same.

**From 2.0.0-rc.3,** these too:

- **A shadow rule no longer lets a request through.** Check each one [before you upgrade](upgrade.md#shadow-rules-after-200-rc3).
- **The gateway makes every request ID itself.** A client that sent its own `X-Request-Id` and looked for it later must read the ID from the response, or search by [`client_request_id`](audit-and-siem.md#one-event).

**From 2.0.0-rc.1 or rc.2,** a cluster also needs a [planned full stop](deployment/upgrade-cluster.md), because the database changes.

The [changelog](../CHANGELOG.md) has every change, with the details.
