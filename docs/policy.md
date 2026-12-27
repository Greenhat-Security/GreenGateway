# Writing a policy

A policy is one JSON file that says who may do what. You can edit it in the admin UI or as a file. This page covers what most policies need. Every field is in the [reference](reference/policy-file.md).

## Roles, routes and rules

| Part | Says | Example |
| --- | --- | --- |
| **Role** | Which permissions a group of callers has | `reporting` has `orders:read` |
| **Route** | Which permission a path needs | `GET /orders` needs `orders:read` |
| **Rule** | An exception, checked before the routes | Deny `DELETE /orders/**` to everyone |
| **Tool** | Which roles may call an MCP tool | `lookup_order` is for `agent` |
| **Default action** | What happens when nothing matches | `deny` |

Use **routes** for the normal case and **rules** for exceptions. A permission is any name you choose; it means something only because a route asks for it. The names that start with `admin:` are the exception, because the [admin API](admin-api.md) checks those itself.

## What decides a request

The gateway goes from top to bottom and stops at the first match:

1. **Rules**, in order. The first enabled rule that matches allows or denies the request. A `shadow` rule decides nothing: it records what it would have denied, and the gateway reads on.
2. **Routes**, in order. The first route that matches the path and method names the permission. A caller whose role has it is allowed. Anyone else is denied.
3. **The default action.**

So an administrator with the permission `*` is still refused on a path that has no route when the default is `deny`. `*` means every permission, and no route has asked for one. Add a route for the path.

## Examples

Only `admin` may delete anything under `/orders`:

```json
{ "methods": ["DELETE"], "path_prefix": "/orders", "permission": "orders:delete" }
```

Block one path for one role, whatever its permissions are:

```json
{
  "id": "no-exports-for-agents",
  "path": "/orders/export",
  "principal": { "roles": ["agent"] },
  "action": "deny"
}
```

Say what a rule is for and who owns it. This needs `"schema_version": "1.0.0"`, and never changes what the rule does. The [quick start policy](../dev/quickstart/policy.json) has two such rules:

```json
{
  "id": "deny-order-export",
  "metadata": {
    "name": "No bulk export of orders",
    "description": "The full export holds customer data.",
    "owner": "Security team"
  },
  "path": "/orders/export",
  "action": "deny"
}
```

You can also fill these in under **About this rule** in the rule editor, and **Rules** lists the rule by its name. If the editor offers a conversion instead, your policy still has the older format: [convert it in Policy Studio](policy-migration.md#converting).

Allow a tool to two roles:

```json
"tools": { "lookup_order": { "allowed_roles": ["admin", "agent"] } }
```

In a rule's path, `*` stands for one segment, `**` for any number of segments, and `{id}` for one named segment. A route's `path_prefix` covers the path and everything below it.

## Things that surprise people

- **Letter case matters.** A deny rule for `/admin` does not match `/Admin`. If your API ignores case, turn on **Ignore upper and lower case** in the rule editor, or add `"case_insensitive": true` to the rule. Setting the default to `deny` is still the safer choice.
- **A final slash matters for allow rules only.** A deny or shadow rule for `/orders` also matches `/orders/`, and one for `/orders/` also matches `/orders`. An allow rule and a route match only what is written.
- **An encoded path has one spelling.** On a route that [accepts encoded paths](reference/upstream-routes.md#paths-with-encoded-characters), a rule for `/files/caf%c3%a9` never matches. Write `/files/caf%C3%A9`.
- **A role name must match exactly.** `Admin` from your identity provider is not `admin` in the policy.
- **MCP needs two grants.** The caller needs the permission of the `/mcp` route and must be allowed for the tool.
- **A tool the policy does not name does not exist** for callers. Name every tool you publish under `tools`.
- **A rule can't open a tool to a role the tool leaves out.** The tool's `allowed_roles` always applies. Add the role there. The rule editor warns you.
- **A shadow rule only records.** A request that the rest of the policy refuses is still refused. In 2.0.0-rc.3 and earlier, a shadow rule let such a request through, so check your shadow rules [before you upgrade](upgrade.md#shadow-rules-after-200-rc3).
- **Shadow mode covers HTTP routes and rules only.** With `enforcement_mode` set to `shadow`, a tool call that `allowed_roles` refuses is still refused, and so is an admin action without its permission.
- **HTTP rules see tool calls too.** When a tool calls an HTTP API, rules also check the method and path it calls. They don't for tools of another MCP server. Write a `tool_name` rule for those.

## Changing a policy safely

1. **Preview.** The rule editor shows which past requests a rule matches. Give the rule a name and a reason, so that the next person knows why it is there.
2. **Shadow.** Save the rule with the action **Shadow**, confirm it, and read **Shadow review** after a few days.
3. **Enforce.** Promote it to **Deny**.
4. **Roll back** from **History** if you need to.

For larger changes, [Policy Studio](policy-studio-guide.md) keeps a draft, simulates it and lists what will change before you publish. It opens with only these tools, and **Show all tools** adds the rest. To make a second person approve every change, set [`POLICY_APPROVAL_REQUIRED=true`](configuration.md#policy_approval_required).

You can also edit the file. The gateway picks up the change and records `policy.file_reloaded`. A file it cannot accept leaves the old policy in place and records `policy.file_reload_failed`.
