# What's new in GreenGateway 2.0

GreenGateway 2.0.0 was released on 27 December 2026. This page lists what it adds to 1.0.1.

- **Start fresh:** run the [quick start](../README.md#quick-start).
- **Coming from 1.0.1:** the gateway needs [a few preparations](upgrade.md#coming-from-101) before it starts. Your policy, audit log and tokens carry over.

These docs describe the code on `main`, which can be ahead of the published image. To read the docs of a published version, open the repository at its tag, such as [`v2.0.0`](https://github.com/Greenhat-Security/GreenGateway/tree/v2.0.0/docs).

## The big changes

| Area | What you get |
| --- | --- |
| **Admin UI** | A new design for desktop and phone, and a [sign-in that lasts](first-token.md) after a reload |
| **Policy Studio** | [Drafts, tests and simulation](policy-studio-guide.md) in a simple view. **Show all tools** has the rest. You can require [a second approver](configuration.md#policy_approval_required) |
| **Connections** | [Upstream services and their credentials](connections/operator-guide.md) in one place |
| **Several gateways** | [Cluster mode](deployment/cluster.md) on PostgreSQL |
| **Audit log** | A [tamper-evident log](audit-and-siem.md#tamper-evident-audit-log) for a single gateway |
| **`ggctl`** | [A command-line tool](ggctl.md) that checks settings and writes deployment files. It is in alpha |

## Policy and access

| Area | What you get |
| --- | --- |
| **Rules** | [Names, reasons and owners](policy.md#examples), and deny rules that [ignore upper and lower case](policy.md#things-that-surprise-people) |
| **Rule editor** | A confirmation in plain words before a rule goes live, and warnings about rules that would do nothing |
| **History** | What each version changed and who approved it, and edits made directly to the policy file |
| **Access reviews** | A **Roles** page, the roles each identity last used, and [CSV downloads](compliance.md#collect-evidence) of roles, identities, tokens and history |
| **Tokens** | An expiry 90 days from today by default, and a warning about a scope that no role, rule or tool names |

## Logs and monitoring

| Area | What you get |
| --- | --- |
| **Logs page** | A sentence that explains each event, a summary of refusals, one row per request, and searches you can share as a link |
| **Audit events** | What a policy change [opened up](reference/audit-events.md#what-a-policy-change-did), and [new filters](audit-and-siem.md#with-the-api) in the API |
| **Metrics and alerts** | [Error rate, latency, readiness, upstream health and policy reloads](deployment/operational-alerts.md), with alerts for a gateway that is not ready or answers with errors |
| **Status** | Whether a second approver is required, how long events are kept, and which upstream pools take traffic |

## APIs and tools

| Area | What you get |
| --- | --- |
| **Paths** | Routes that accept [spaces, accents and escaped `@`](reference/upstream-routes.md#paths-with-encoded-characters) |
| **OpenAPI import** | A warning about [parameters a tool can't send](connections/openapi-catalogs.md#parameters-a-tool-cannot-send), before you register it |
| **Health checks** | An API with a [health check](reference/upstream-routes.md#health-checks) takes traffic after its first good check |
| **What callers see** | `Retry-After` on a `429`, the reason on a path refused with `unsafe_path`, and the needed scope on a `401` from `/mcp` |
| **What your APIs see** | A [`User-Agent`](connections/operator-guide.md#tests-and-catalog-refreshes) on the gateway's own calls |

## If you come from a release candidate

Read the lines for your version and every newer one.

| You run | What behaves differently in 2.0.0 |
| --- | --- |
| **rc.5** | A shadow rule that reads a tool's arguments no longer hides that tool from `tools/list` |
| **rc.4** | A deny rule covers its path [with or without a final slash](upgrade.md#deny-rules-and-final-slashes). `ggctl validate --env` warns about a [misspelt setting](ggctl.md#validate), and `--strict` fails on it. Some admin pages have new names, such as **Rules** for Rulebase and **Logs** for Log explorer |
| **rc.3** | A shadow rule [no longer lets a request through](upgrade.md#shadow-rules-only-record). The gateway makes every request ID itself, so a caller's own `X-Request-Id` is found under [`client_request_id`](audit-and-siem.md#one-event) |
| **rc.1 or rc.2** | The database changes, so a cluster needs a [planned full stop](deployment/upgrade-cluster.md) |

The [changelog](../CHANGELOG.md) has every change, with the details.
