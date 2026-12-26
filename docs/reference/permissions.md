# Admin permissions

What each `admin:` permission lets a role do. Give a role only the ones it needs, in the policy's [`roles`](policy-file.md). `*` stands for all of them, and for every permission of your own.

**An admin role needs two things:** the permission your policy's route for `/v1/admin` asks for, and the permissions below for what it does there. In the [quick start policy](../../dev/quickstart/policy.json) that route asks for `admin:console`, which is a name chosen in that policy and not one the gateway checks itself.

## Ready-made roles

| Role | Permissions |
| --- | --- |
| Read everything, change nothing | The `auditor` role in the [quick start policy](../../dev/quickstart/policy.json) |
| Approve policy changes made by others | The `approver` role there |
| Ship events to a log system | `admin:audit:read`, or `admin:audit:stream` for the live stream |

## Policy

| Permission | Allows |
| --- | --- |
| `admin:policy:read` | Read the policy, its history, drafts, tests, analysis findings and approval requests. Check a policy without publishing it |
| `admin:policy:write` | Change the policy: rules, drafts, stored tests, rollback, and publishing an approved change |
| `admin:policy:approve` | Approve or reject someone else's change. Needs `admin:policy:read` too |
| `admin:policy:simulate` | Run tests, simulations and replays of past traffic. Needs `admin:policy:read`; a replay also `admin:audit:read` |
| `admin:policy:analyze` | Run the policy analysis. Needs `admin:policy:read` |
| `admin:policy:evidence:read` | Make and read evidence packages. Needs `admin:policy:read`, and what each section needs |
| `admin:policy:evidence:export` | Have the gateway sign a package |
| `admin:suggestions:read`, `admin:suggestions:write` | See the rules the gateway suggests; generate, accept or dismiss them |

## Watching

| Permission | Allows |
| --- | --- |
| `admin:audit:read` | Search and export the audit log, and check it for tampering |
| `admin:audit:stream` | Follow events live |
| `admin:status:read` | See the **Status** page |
| `admin:cluster:read` | See the replicas of a cluster |
| `admin:traffic:read`, `admin:traffic:write` | See discovered endpoints; mark them as reviewed |
| `admin:signals:read`, `admin:signals:write` | See signals; acknowledge or dismiss them |
| `admin:schema:read` | See which endpoints and tools have a schema, and what was inferred from traffic |

## People and tokens

| Permission | Allows |
| --- | --- |
| `admin:principals:read` | See who has used the gateway, and their admin sessions |
| `admin:principals:write` | End a person's admin sessions, and revoke tokens the gateway holds for them |
| `admin:tokens:read` | List service tokens. Never shows a token |
| `admin:tokens:write` | Issue, rotate, revoke and delete service tokens, within the [roles the caller may pass on](service-tokens-api.md) |

## Connections and tools

| Permission | Allows |
| --- | --- |
| `admin:connections:read` | List Connections, without their secrets |
| `admin:connections:write` | Create, change and delete them |
| `admin:connections:secrets:write` | Also needed to set, clear or redirect a credential |
| `admin:connections:test`, `admin:connections:refresh` | Test one; read its list of tools again |
| `admin:tools:read`, `admin:tools:write` | List tools; register tools from an OpenAPI document |
| `admin:tools:execute` | Call a tool from the playground |
| `admin:tools:approvals:review` | Review a prepared change to an API [made through a tool](../connections/caller-assertions.md#preparing-and-reviewing-a-mutation) |
| `admin:mcp:clients:read` | Get [ready-made settings for MCP clients](../mcp-clients.md) |

## Configuration

These matter if the gateway runs from a [configuration bundle](../configuration-bundles.md).

| Permission | Allows |
| --- | --- |
| `admin:config:read` | See the configuration's source, revisions and setup checklist |
| `admin:config:validate` | Check a bundle and plan a change with it. Records nothing |
| `admin:config:write` | Apply or roll back a revision. A change to the policy or tools also needs their own write permission |
| `admin:config:secrets:write` | Also needed to change a secret reference, or where a credential is sent |
| `admin:config:export` | Export the configuration. It holds references to secrets, never their values |
| `admin:diagnostics:run` | Run the checks of configured connections |

The exact permission of every admin route is in the [OpenAPI document](../openapi/admin.v1alpha1.openapi.json), as `x-greengateway-permission`. The policy check warns about an `admin:` permission that is not in this list and that no route asks for.
