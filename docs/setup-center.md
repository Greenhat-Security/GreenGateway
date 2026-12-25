# The Setup Center

Status: alpha (issue #242; [ADR-0008](adr/0008-setup-cli-and-configuration-bundles.md#setup-center)).

The Setup Center is the admin UI page at `{ADMIN_PREFIX}/setup`. It says what is left to do before a gateway is ready for production and where its configuration comes from, and on a gateway in ledger mode it changes that configuration. It is part of a configured gateway: it needs a signed-in administrator and never creates the first one. To create a first configuration, use [`ggctl init`](ggctl.md#init) or [`ggctl init --web`](ggctl.md#init---web).

What it shows and offers comes from the gateway ([setup status](reference/configuration-api.md#setup-status)). An action appears only when this gateway's source mode allows it and your roles hold the permission it always needs.

## What you can do in each mode

| Source mode | Checklist, source, export | Check a bundle | Change the configuration |
| --- | --- | --- | --- |
| `environment` | Yes | Yes | No. Change the environment and restart |
| `bundle` | Yes, and whether the mounted bundle has changed | Yes, and compare it with the served one | No. Change the bundle and [roll it out](deployment/bundle-rollouts.md) |
| `ledger` | Yes, with the revision history | Yes | Yes: record a bundle or an earlier revision, and apply a change of the policy alone or the tools alone at once |

The page cannot restart a gateway. A recorded change that needs a restart is shown as waiting until the gateway has started again with it.

## The readiness checks

The checks are advice: none of them stops the gateway. `skipped` means a check does not apply or was not made, and never that it passed.

| Check | Warns when | What to do |
| --- | --- | --- |
| `authentication` | Requests are accepted without sign-in | Set [`AUTH_ENABLED`](configuration.md#auth_enabled) to `true` and [`AUTH_MODE`](configuration.md#auth_mode) to `required` |
| `identity_provider` | No provider can sign anyone in | Add one to [`AUTH_PROVIDERS`](configuration.md#auth_providers) |
| `admin_login` | Administrators cannot sign in with a browser | Set [`ADMIN_LOGIN_PROVIDER`](configuration.md#admin_login_provider) |
| `public_url` | [`GATEWAY_PUBLIC_URL`](configuration.md#gateway_public_url) is unset or is not `https` | Set it to the address callers use |
| `policy_default_deny` | A request no rule matches is allowed | Set the policy's `default_action` to `deny` |
| `policy_enforced` | The policy only records what it would refuse | Set its `enforcement_mode` to `enforce` |
| `policy_roles` | A role grants every permission (`*`) | List the permissions the role needs |
| `csrf` | Cookie sessions are not protected against cross-site requests | Leave [`CSRF_ENABLED`](configuration.md#csrf_enabled) at `true` |
| `private_egress` | The gateway may connect to private addresses | Leave [`EGRESS_DENY_PRIVATE_IPS`](configuration.md#egress_deny_private_ips) at `true`, and allow the private destinations you need by name |
| `audit_durability` | A decision can be acted on before it is recorded | Leave [`AUDIT_DURABILITY`](configuration.md#audit_durability) at `required` |
| `audit_storage` | Audit records are kept nowhere | Set [`AUDIT_SQLITE_PATH`](configuration.md#audit_sqlite_path), or select the `audit` store in the bundle |
| `upstream` | Nothing is configured to proxy to | Configure an upstream. Skipped when Connections may provide one |
| `configuration_active` | A restart would serve something else: a recorded revision, or a changed mounted bundle | Restart the gateway |

## Changing a ledger gateway's configuration

1. Choose the bundle's files. The gateway checks them and shows what they would change, with a risk for each change that has one. Nothing is recorded yet.
2. Accept each risk by name. A change that could lock administrators out (`risk.admin_access_path_removed`) cannot be accepted here. Make it [offline](deployment/recovery-and-lockout.md#ledger-mode).
3. Choose **Record revision** to keep it for the next start, or **Apply now** when only the policy or only the tools change. A policy applied now must first pass the policy API's own checks, required [policy tests](policy-tests.md) included; one recorded for the next start is not run against them.

If someone else changed the configuration in the meantime, nothing is recorded and the page asks you to check the bundle again. `ggctl plan`, `apply` and `rollback` do [the same from a command line](ggctl.md#plan-apply-and-rollback).

## Permissions

| To | Your roles need |
| --- | --- |
| See the page | `admin:config:read` |
| Check a bundle and see what it changes | `admin:config:validate` |
| Record or apply it | `admin:config:write`, and every permission the change itself needs, such as `admin:policy:write` |
| Export | `admin:config:export`, `admin:policy:read` and `admin:tools:read` |

Under a default-deny policy these routes need route rules too, or everyone gets a `403`. An upgrade does not add them. Put these in the policy's `routes`, in this order and before any broader rule for `/v1/admin`, and leave out what nobody should do. With a custom [`ADMIN_PREFIX`](configuration.md#admin_prefix), change the paths. A policy with `"schema_version": "1.0.0"` also needs an `id` on each rule.

```json
{"methods": ["GET"], "path_prefix": "/v1/admin/setup/status", "permission": "admin:config:read"},
{"methods": ["GET"], "path_prefix": "/v1/admin/openapi.json", "permission": "admin:config:read"},
{"methods": ["GET"], "path_prefix": "/v1/admin/config", "permission": "admin:config:read"},
{"methods": ["POST"], "path_prefix": "/v1/admin/config/revisions", "permission": "admin:config:write"},
{"methods": ["POST"], "path_prefix": "/v1/admin/config/rollback", "permission": "admin:config:write"},
{"methods": ["POST"], "path_prefix": "/v1/admin/config/exports", "permission": "admin:config:export"},
{"methods": ["POST"], "path_prefix": "/v1/admin/config", "permission": "admin:config:validate"},
{"methods": ["POST"], "path_prefix": "/v1/admin/diagnostics", "permission": "admin:diagnostics:run"}
```

The [development policy](../dev/policy.json) has a rule for every admin route. If nobody can sign in, see [recovery and lockout](deployment/recovery-and-lockout.md).
