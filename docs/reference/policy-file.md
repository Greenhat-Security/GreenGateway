# Policy file

Every member of the policy document. If you are writing your first policy, start with [Writing a policy](../policy.md).

## At a glance

| Member | What it holds | Details |
| --- | --- | --- |
| `schema_version` | `0.1.0`, or `1.0.0` for [policy v1](#policy-v1). Required | |
| `id` | A name for the policy, for your records | |
| `default_action` | `allow` or `deny`, when nothing matches. Set it to `deny` | |
| `enforcement_mode` | `enforce`, or `shadow` to record what would be denied and forward it | |
| `roles` | The permissions of each role | [Roles](#roles) |
| `routes` | The permission each path needs | [Route rules](#route-rules) |
| `rules` | Exceptions, checked before the routes | [Direct rules](#direct-rules) |
| `tools` | Who may call each MCP tool, for how long and how many at once | [Tools file](tools-file.md#upstream-and-roles) |
| `rate_limits` | Extra limits for some callers or paths | [Rate limits](#rate-limits) |
| `egress` | Which hosts, networks and ports the gateway may call | [Schema](../schemas/policy.v0.schema.json) |
| `identity_mappings` | Roles from verified facts, not only from the token's role claim. Policy v1 only | [Identity mappings](#identity-mappings-and-conditions) |

The first match wins in `routes`, `rules` and `rate_limits`, so order matters. In a matcher such as `methods` or `issuers`, an empty list means "any".

## Policy v1

Set `"schema_version": "1.0.0"` when you need identity mappings, rule conditions or [metadata](#metadata). The members you already use mean the same in both versions. Nothing moves your policy to v1 by itself; see [moving to policy v1](../policy-migration.md).

Version 1 is stricter:

- **Every rule, route and rate limit needs an `id`,** unique across all of them: 1 to 64 letters, digits, `.`, `_` or `-`, starting with a letter or digit.
- **Unknown members are errors,** at every level. So are repeated members and `null`.
- **Limits:** at most 1 MiB, and no number larger than 9007199254740991 either way.
- **Only `1.0.0` selects it.** `1.0` or `1.1.0` is refused.

The [schema](../schemas/policy.v1.schema.json) lists every member. A 0.x document can't carry the v1 `id` members on routes and rate limits, so it means the same to every release that accepts it. For clusters and older releases, see [compatibility](#cluster-and-older-releases).

## Identity mappings and conditions

Both need policy v1.

- **An identity mapping** gives roles to callers by facts their identity provider vouched for, such as their organization. Once `identity_mappings` is present, even empty, roles come only from mappings, and the token's own role claim no longer counts by itself.
- **A condition** narrows one rule, for example to an office network or a tool argument.

This gives the `support` role to Example Corp's support staff, and denies them exports from outside the office network:

```json
{
  "schema_version": "1.0.0",
  "default_action": "deny",
  "roles": {
    "admin": { "permissions": ["*"] },
    "support": { "permissions": ["orders:read"] }
  },
  "identity_mappings": [
    {
      "id": "administrators",
      "issuer": "https://idp.example.com",
      "claimed_roles": ["admin"],
      "grant_roles": ["admin"]
    },
    {
      "id": "example-corp-support",
      "issuer": "https://idp.example.com",
      "organizations": ["example-corp"],
      "claimed_roles": ["support"],
      "grant_roles": ["support"]
    }
  ],
  "rules": [
    {
      "id": "exports-from-the-office",
      "path": "/orders/export",
      "principal": { "roles": ["support"] },
      "conditions": { "not": { "source_network": { "cidrs": ["203.0.113.0/24"] } } },
      "action": "deny"
    }
  ],
  "routes": [
    { "id": "admin", "path_prefix": "/v1/admin", "permission": "admin:console" },
    { "id": "read-orders", "methods": ["GET"], "path_prefix": "/orders", "permission": "orders:read" }
  ]
}
```

The first mapping keeps the administrators in: the gateway refuses to publish a policy that nobody could change afterwards.

When a fact a rule needs is unknown, the request is refused, never guessed.

### Exact rules

Identity mappings apply everywhere roles do: the HTTP lane (direct shadow observations included), tool invocation admission, tool listing and inventory eligibility, the rendered-HTTP rules of local and OpenAPI tools, rate-override selection, and the management lane -- every admin permission check, `GET /v1{ADMIN_PREFIX}/capabilities`, the `X-GreenGateway-Policy-Write` header, and the scope check of service-token creation and rotation.

All of them resolve a principal's internal roles by the same mappings from the same facts, so one request is never judged by two role sets. It also **enforces every rule condition**: `organization`, `scope`, `claim`, `source_network`, `header`, `query` and `time_window` leaves on the HTTP lane and the tool lanes, and `tool_argument` leaves on tool invocation admission, decided only once the call's arguments have passed the tool's input schema (below).

- `identity_mappings` is an ordered array. Present, even empty, it puts the policy in **mapped-role mode**: a principal then holds exactly the internal roles the mappings that apply to it grant, and its claimed roles (the provider's role claim, or a service token's scopes) are only attributes a mapping may test. Each mapping has an `id` (unique across `rules`, `routes`, `rate_limits` and `identity_mappings`), one required `issuer`, optional `auth_methods`, `subjects`, `organizations`, `claimed_roles` and `scopes` lists, and a required, non-empty `grant_roles` list whose every entry must be defined under `roles`.

  A mapping applies to a principal authenticated by exactly its issuer (after the canonicalization every policy issuer gets) whose authentication method, subject, verified organization, claimed roles and verified OAuth scopes each satisfy the mapping's list for it when that list is not empty: any listed value satisfies a list, and every non-empty list must be satisfied.

  The internal roles are the sorted, de-duplicated union of `grant_roles` over every mapping that applies, so the order of mappings never changes them. Every mapping is issuer-bound: a service token carries no issuer, so in mapped-role mode it holds no internal role until a reviewed source of service-token identity exists, and an anonymous caller holds none in either mode.

  Route permissions, rule and rate-override principal roles, tool `allowed_roles`, and management permissions and token delegation are all judged by the internal roles. The verified organization a mapping's `organizations` list tests is the principal's organization as its own provider's `org_claim` (see [Authentication providers](auth-providers.md#claims-and-roles)) stated it; it is never read from a request header, so a header such as `X-Org-Id` changes no role, and an organization claimed under one issuer never satisfies a mapping bound to another.

  A principal whose provider verified no organization (no `org_claim`, a missing or non-string claim, a service token or a client certificate) has none, and a mapping that lists `organizations` does not apply to it. An organization longer than 8192 bytes is not compared but refused, under a policy that reads one (identity mappings or an `organization` condition) only: the data lanes answer `403` with `policy_evaluation_error`, and in mapped-role mode the management lane grants no permission.

  The `scopes` a mapping tests are the principal's verified OAuth scopes as its JWT provider's validation captured them (see [Authentication providers](auth-providers.md#claims-and-roles)), never a request header and never its roles; each entry is an RFC 6749 scope token.

  A principal whose authentication captured no scope fact -- one no JWT validation produced (a `cookie_session` provider's session, a client certificate or a service token), or a token whose scope claim was past the capture bounds -- cannot be judged under a mapping that lists `scopes`: in mapped-role mode its internal roles are undetermined, so the data lanes refuse it with `policy_evaluation_incomplete` and the management lane grants it no permission, rather than treat it as holding none.

  At most 256 mappings and 64 values per list.
- A direct rule may carry `conditions`: one node of a bounded typed tree, never a script or a regular expression. A node is an object with exactly one operator: `all` or `any` (1 to 16 operands), `not`, or a leaf.

  The leaves are:

  | Leaf | Members | Matches when |
  | --- | --- | --- |
  | `organization` | `issuer`, `in` | The principal was authenticated by exactly that issuer and its verified organization is listed |
  | `scope` | `issuer`, `in` | The principal was authenticated by exactly that issuer and one of the OAuth scopes its verified `scope` or `scp` claim granted is listed. Each value is an RFC 6749 scope token |
  | `claim` | `issuer`, `name`, `in` | The principal was authenticated by exactly that issuer and some value of its verified claim `name` equals a listed string, number or boolean: strings and booleans exactly, numbers by value, any element of a list claim. `name` is a claim name or dotted path exactly as that issuer's JWT provider lists it in `verified_claims` |
  | `source_network` | `cidrs` | The canonical client address the gateway derived after trusted-proxy processing lies in a listed network, never a forwarding header. CIDRs carry no host bits |
  | `header` | `name`, `in` | Some occurrence of that request header is exactly a listed value. Field lines are compared whole, and names are written in lowercase |
  | `query` | `name`, `in` | Some occurrence of that decoded query parameter is exactly a listed value. The empty string matches a parameter without a value |
  | `tool_argument` | `pointer`, `in` | The schema-validated argument at that RFC 6901 pointer of at most 8 tokens and 256 bytes is a scalar equal to a listed one: strings and booleans exactly, numbers by value, so `1` and `1.0` are one number. An argument the call did not pass, or an array or object, matches nothing |
  | `time_window` | `from`, `until` | The evaluation instant lies in `[from, until)`, each written `YYYY-MM-DDTHH:MM:SSZ` in UTC, which has no daylight-saving transitions |

  A `claim` leaf refuses the identity, scope, email and credential claims `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `sid`, `nonce`, `at_hash`, `c_hash`, `s_hash`, `cnf`, `scope`, `scp`, `email` and any name containing `token`, `secret`, `passw` or `credential`, with `condition_name_forbidden`.

  `header` and `query` are valid only in HTTP path rules and `tool_argument` only in `tool_name` rules; the identity leaves `organization`, `scope` and `claim` are valid in both. An identity leaf is issuer-bound: a principal another issuer authenticated, a service token (which carries no issuer) and an anonymous caller certainly do not match it, so under `not` they do.

  A header or query name that can carry a credential, an identity or hop-by-hop routing is refused (`condition_name_forbidden`): `Authorization`, `Cookie`, `Host`, `Forwarded`, `X-Forwarded-*`, hop-by-hop fields, any header name containing `auth`, `token`, `key`, `session`, `user`, `email`, `role`, `group`, `tenant` and similar fragments, and query names such as `code`, `state` or any containing `token`, `key` or `signature`.

  A tree nests at most 4 levels and holds at most 32 nodes; each leaf lists 1 to 32 values of at most 256 bytes. Conditions are read only when every other predicate of the rule matches, and the rule matches only when they certainly hold.
- **The facts a served condition reads.** A lane captures exactly the facts the policy's identity mappings and conditions read, and none for a policy that has neither. The organization is the authenticated principal's, as above.

  The scopes and claims are the authenticated principal's too, as its JWT provider's validation verified them (see `verified_claims` under `AUTH_PROVIDERS`), and never a request header: `Scope`, `X-Scope`, a header named like a claim or a forwarded identity header changes nothing.

  A scope or claim the principal's authentication did not capture is unknown, not absent: a `cookie_session` provider's session, a client certificate or a service token carries no scope or claim fact (an admin login session carries those of the access token it revalidates on every request); a claim the provider does not allowlist, or whose value is not a string, boolean, number or list of at most 32 strings of at most 256 bytes without control characters, is not captured; and a scope claim that is not a space-delimited string or an array of scope tokens, or that grants more than 256 scopes or one longer than 256 bytes, yields no scope fact. Such a token still authenticates, but a `scope` or `claim` leaf it reaches makes the request `policy_evaluation_incomplete`, whether the leaf sits under `not` or not.

  A claim the token simply did not carry is verified absent and matches nothing. Scopes are never roles: a service token's scopes are its claimed roles, as before, and are never a scope fact, and a JWT's scopes become roles only if an operator names the scope claim as `roles_claim`.

  The source address is the canonical client address, the one audit records: the connection peer, or, only when that peer is in `TRUSTED_PROXY_CIDRS` with `TRUST_PROXY_HEADERS=true`, the nearest `X-Forwarded-For` hop a trusted proxy did not append (then `X-Real-IP`); a client's own forwarding headers never move it.

  Headers are only those a `header` leaf names, every occurrence in the order received; names match case-insensitively, values exactly and case-sensitively, and a field line is compared whole, so `X-Environment: prod, canary` is one value and does not match `canary`, while two lines `prod` and `canary` do. A value that is not UTF-8 is an occurrence that matches nothing.

  The query is decoded as `application/x-www-form-urlencoded` (`&` separates parameters, the first `=` a name from its value, `+` is a space, `%XX` a byte; `;` is not a separator, empty pieces are skipped, and a parameter without `=` has the empty value), strictly: a `%` not followed by two hexadecimal digits, a decoded byte sequence that is not UTF-8 or a decoded control character anywhere in the query refuses the request with `403` and reason `policy_query_undecodable`, because lenient decoders disagree about exactly those inputs.

  Repeated keys are kept in order and any occurrence may match. The instant is the system clock in whole UTC seconds, so `[from, until)` is decided exactly at both boundaries. More than 128 occurrences of the referenced headers or query parameters, or one longer than 8192 bytes, is refused with `policy_evaluation_error` rather than truncated.

  A request without a connection peer has no source address: a `source_network` leaf it reaches is unknown, so the request is refused with `policy_evaluation_incomplete` whether the leaf sits under `not` or not. The tool lanes read the organization, the scopes and claims, the canonical client address the MCP or admin-playground call entered with (an internal call has none) and the same clock; a tool call carries no headers or query of its own, so a rendered tool request that reaches an HTTP rule whose conditions read one is refused (`policy_evaluation_incomplete`), and inventory eligibility, which previews a call it has no address for, reports a tool rule over `source_network` as ineligible with that reason.

  Historical replay records none of these facts, so a replayed request a condition reads is `missing_matcher_fact`.
- **Tool arguments.** A `tool_argument` pointer must be *eligible* for the tool its rule names: it resolves through the tool's input schema by declared `properties` alone -- every schema it passes through has `"type": "object"` and lists the next token under `properties` -- to a schema whose `type` is exactly `"string"`, `"integer"`, `"number"` or `"boolean"`, and no schema on the way is `writeOnly` (anything but `false`), has `format: "password"`, or composes or references others (`$ref`, `$dynamicRef`, `allOf`, `anyOf`, `oneOf`, `not`, `if`/`then`/`else`, `dependentSchemas`, `patternProperties`), because a schema elsewhere could then mark the field secret or widen what it accepts.

  An array index, an undeclared or additional property, or a type list is ineligible too. Publication refuses a rule that reads an ineligible pointer of a registered tool (`condition_pointer_ineligible`, below); a rule for a tool the registry does not hold is only the `tool_not_registered` warning.

  Tool invocation admission decides as before -- the tool's entry, enabled state and identity constraints first -- and asks for the arguments only when the tool's `tool_name` rules reach a `tool_argument` leaf with nothing else deciding the call: the arguments are then validated against the tool's input schema exactly as the call's work validates them, a call they fail is refused as invalid (`invalid_params`, the same problems and observation as before, audited as `tool.invoke_rejected` with reason `invalid_params` and no rule decided), and a valid call is decided again by the same policy snapshot with the eligible scalars at the pointers its rules read and nothing else -- every other field, a secret-marked one included, never reaches the evaluator.

  All of this happens before any queue slot, concurrency permit or cluster execution lease is taken, so a call an argument rule refuses holds no capacity. A caller its entry refuses never has its arguments validated, and a policy whose rules read no argument decides, validates and allocates exactly as before.

  When the tool's served schema makes one of those pointers ineligible -- a policy loaded from `POLICY_FILE`, which publication checks do not cover, or a tool whose schema changed after publication -- no argument is captured at all, so a rule that reads one is unknown and the call is refused with `policy_evaluation_incomplete`, never decided as though the field were absent.

  More than 128 referenced scalars or a string over 8192 bytes is refused with `policy_evaluation_error`. A call that brings no arguments to admission -- a task-mode `tools/call`, refused anyway -- is refused with `policy_evaluation_incomplete` when an argument rule is reached.

  Listing (`tools/list`) and inventory eligibility preview a tool without any call, so neither ever has arguments: a tool whose listing reaches an `allow` or `deny` rule over its arguments is not listed, and inventory reports it ineligible with `policy_evaluation_incomplete`. A `shadow` rule over its arguments never hides a tool: the other rules decide. Rendered tool HTTP rules are unchanged: they are HTTP path rules, which may not read tool arguments.

  No argument value appears in an audit record, decision trace, metric or response other than the validation problems a caller is already told.
- Simulation and policy-test cases state those facts with an optional typed `facts` member ([`policy-simulation.v1`](../schemas/policy-simulation.v1.schema.json), [`policy-tests.v1`](../schemas/policy-tests.v1.schema.json)): `source_ip` (an address without a port), `headers` and `query` (objects from a name to the values of its occurrences, in order; header names lowercase) `now` (`YYYY-MM-DDTHH:MM:SSZ`) and `arguments` (a tool invocation's arguments as they stand after the tool's input schema accepted them: one JSON object nested at most 8 levels deep, of at most 128 values with member names of at most 256 bytes and strings of at most 8192 bytes).

  `http` cases may state the first four, `tool` cases `source_ip`, `now` and -- for the `invocation` operation only -- `arguments`, `tool_http` cases only `source_ip` and `now` (`fact_not_applicable` otherwise), and `rate` and `egress` cases none. A case's arguments are reduced to the scalars at the pointers the tool's rules read, as the live lane reduces a validated call's; the simulator has no tool registry, so it does not re-validate them or judge pointer eligibility, which publication checks.

  A fact a condition reads that the case does not state is unknown, so the case is indeterminate (`missing_matcher_fact`) and a test case is `incomplete`, never passed; an empty `headers` or `query` object states a request that carried none.

  A header or query name a condition could not read -- credentials, identity, hop-by-hop or forwarding fields -- is refused with `forbidden_field`, more than 128 occurrences or argument values with `too_many_facts`, arguments that are not an object with `invalid_type` and arguments past the other bounds with `invalid_value`, and no stated value is repeated in a result, trace, diagnostic, report, evidence package or audit record. The simulator never reads the clock: a case states its instant.
- Simulations, policy test runs and evidence packages describe a synthetic principal's organization with an optional `organization` member (1 to 8192 bytes; omitted, the principal has none) in the principal objects of [`policy-simulation.v1`](../schemas/policy-simulation.v1.schema.json) and [`policy-tests.v1`](../schemas/policy-tests.v1.schema.json), and decide it exactly as the live lanes do: read only when an identity mapping or an `organization` condition reads it. Historical replay leaves the organization not recorded, because retained observations never recorded one, so a replayed request whose roles turn on an organization mapping is indeterminate (`missing_matcher_fact`), never a guess.
- A fact a mapping or condition reads that was not captured -- a retained request whose headers were not kept, say -- is unknown, never a guessed no-match: `all`, `any` and `not` use three-valued logic, and an evaluation that reaches an unknown rule, or a principal whose internal roles turn on an unknown organization, is indeterminate (`missing_matcher_fact`), never an allow.

  A captured fact that is absent, such as a header the request did not carry, is a certain no-match. Fact values never appear in a decision trace, diagnostic message, audit record or metric; a trace given with captured facts says only that it was, and is never reused for another question. Cluster mode judges such a document exactly as standalone mode does.

## Route rules

Route rules in a policy's `routes` array are evaluated in document order. The first rule whose `path_prefix` matches the request path, whose `methods` match the request method, and whose optional `hosts` list matches the request host determines the required permission. `hosts` entries are exact hostnames without ports and match case-insensitively; ports in the request `Host` header are ignored. Duplicate hosts in one rule are rejected case-insensitively.

When proxy fallback selects a host-qualified `UPSTREAM_ROUTES` entry, authorization requires a matching policy route with a non-empty `hosts` list. Gateway-owned handlers such as `/mcp`, probes, and admin routes are not proxy fallbacks and keep their normal path policy even when their host and path would match an upstream entry. A route rule with omitted or empty `hosts` cannot authorize the fallback request.

Direct firewall `deny` rules still apply, but direct `allow` and `shadow` rules and `default_action: "allow"` cannot bypass this binding. A first-matching direct shadow still emits `authz.would_deny` before host-route evaluation. If no matching host-bound route exists, the gateway returns `403 Forbidden` and audits `reason: "host_policy_required"` together with the selected upstream host, path prefix, and origin.

## Direct rules

Direct firewall rules in `rules` are also evaluated in document order with first-match-wins semantics. For a host-qualified proxy fallback, the binding guard prevents direct `allow` and `shadow` rules from authorizing the upstream, preserves the first matching shadow's audit signal, and applies the first matching `deny`; authorization must still come from a host-bound route rule.

A `shadow` rule observes and never opens access. (Before 2.0.0 [it could](../upgrade.md#shadow-rules-only-record).) When it is the first rule to match, the gateway also asks what the policy answers without its shadow rules. If that forwards the request, the request goes through and `authz.would_deny` names the shadow rule. If it refuses, the request gets `403`, and the log holds both the shadow rule's `authz.would_deny` and an `authz.denied` with the real reason. A `tool_name` rule works the same way: a deny below a shadow rule still refuses the call and hides the tool. Before, a shadow rule forwarded whatever it matched first.

Each rule may set `enabled` to `true` or `false`; omitted `enabled` values default to `true` so existing policy files remain active without edits.

A rule with `enabled:false` is skipped entirely during live request evaluation, as if it were not present in the rulebase, so the request falls through to the next rule and then to the policy default action if no enabled rule matches.

Paths are compared byte for byte, in routes and in direct rules, with one exception for a [final slash](#final-slash). Matching is case-sensitive, as HTTP paths are. A `deny` rule on `/payments/**` does not match `/Payments/1`, which is then judged by the next rule, the routes and `default_action`.

A `deny` rule on a path may set `"case_insensitive": true`. It then matches every spelling in upper and lower case:

```json
{ "id": "block-vault", "action": "deny", "methods": ["*"], "path": "/vault/**", "case_insensitive": true }
```

This also refuses `/Vault/keys` and `/VAULT/keys`. Only the letters A to Z are folded, so `/É` and `/é` stay different. `*`, `**` and `{name}` match as before. The default is `false`. On an `allow` or `shadow` rule, or on a rule for a tool, the policy is refused with `invalid_value`. In a cluster the policy is refused with `409 capability_not_advertised` until every replica runs a version that knows the setting.

When the upstream behind a route treats paths case-insensitively, a `deny` rule without that setting does not close every spelling. Keep `default_action` at `deny` and grant the route's permission only to the callers who may reach it, so that the allow side is what has to match.

<a id="final-slash"></a>**Final slash.** A `deny` or `shadow` rule on a path covers it with or without one final slash:

| Rule path | Also matches | Does not match |
| --- | --- | --- |
| `/orders` | `/orders/` | `/orders//`, `/orders/7` |
| `/orders/` | `/orders` | `/orders/7` |
| `/orders/{id}` | `/orders/7/` | `/orders/` |

An `allow` rule and a route match only the path as written. To refuse one of the two and let the other through, put an `allow` rule for that path before the `deny` rule. Before 2.0.0, a `deny` or `shadow` rule also [matched only the path as written](../upgrade.md#deny-rules-and-final-slashes).

A tool observation `MCP /mcp/tools/<name>` in the audit log and in Traffic is a label for a tool call, not a request: no HTTP path rule sees a tool call, so a rule that should block a tool is a `tool_name` rule.

HTTP direct rules also evaluate each local or OpenAPI-generated tool's fully rendered upstream method and path after argument validation and immediately before egress. A matching `deny` blocks the upstream request, `shadow` emits `authz.would_deny` and continues unless a later rule denies the request, and `allow` continues only after the tool's own `enabled`, `allowed_roles`, and exact `tool_name` rule checks have succeeded. Audit events include the tool name, rendered method and path, and matched rule id. Remote MCP proxy tools do not render a local HTTP operation, so HTTP path rules do not apply to them; use `tool_name` rules and `tools.<name>` policy for those tools.

Before that rule is evaluated, rendering holds the request to the bounds tool policy evaluates. A method longer than 64 bytes, or a rendered path that is longer than 8 KiB, relative, contains an empty segment (`//`, including one an empty-string path argument produces) or a dot segment, or carries a malformed percent escape, fails the call as a tool configuration error and nothing is sent.

Arguments that leave only dots in a segment fail it too, such as empty arguments in `/{major}.{minor}.{patch}`. Earlier releases sent such requests upstream, so a `path_template` containing `//` now fails on every call. One invocation is judged by one policy snapshot, from admission through its queue wait to its rendered request: a policy installed meanwhile applies to the next call, never to part of this one.

The admin playground additionally rechecks its execute permission and the rendered request's direct rules against the live policy immediately before egress, so a revocation or deny published while it waited still refuses it.

Identity constraints are issuer-aware. A direct rule's `principal` matcher may contain `roles`, `issuers`, `auth_methods`, and `principal_ids`. Non-empty dimensions are combined with AND semantics, while multiple values inside one dimension use OR semantics. For example, `{"roles":["operator"],"issuers":["https://idp.example/"],"auth_methods":["bearer_token"],"principal_ids":["user-123"]}` matches only a bearer-authenticated `user-123` carrying the `operator` role from that issuer. Valid auth methods are `bearer_token`, `session_cookie`, `service_token`, and `client_certificate`. Empty or omitted dimensions are unconstrained.

HTTP path rules may also carry an optional `dispatch` provenance matcher. Omitting `dispatch` preserves the historical globally scoped behavior, but explicitly setting `dispatch`, `upstream_origin`, or `route_id` to JSON `null` is invalid so a purported binding cannot silently become unbound. `"dispatch":{"kind":"contextless"}` matches only requests whose routing classification completed without selecting a proxy upstream. `"dispatch":{"kind":"legacy","upstream_origin":"https://api.example.test"}` matches only the legacy fallback at that normalized HTTP(S) origin and explicitly excludes host/path routes, including routes that select the same origin.

`"dispatch":{"kind":"route","route_id":"payments"}` matches only the stable logical proxy route named `payments`; endpoint weights, ordering, health, and physical origins cannot change that authorization identity. Route IDs use the same validated 1–64 character syntax as `UPSTREAM_ROUTES[].id`. Origins containing a path, query, fragment, credentials, an uppercase or non-HTTP(S) scheme, or an invalid authority are rejected; host spelling and default ports are normalized for runtime comparison.

Rendered tool HTTP egress has no trusted inbound dispatch classification, so it skips dispatch-bound rules and evaluates only unbound HTTP rules; use an unbound rule when a path policy must apply to both inbound requests and tool operations. `dispatch` is invalid on MCP `tool_name` rules.

Suggestion acceptance always recomputes this field from current trusted routing state and persists it on HTTP rules; the field is intentionally omitted from the rule PATCH surface so routine edits cannot remove the provenance boundary. Requests and historical preview events without trusted `routing_context_known:true` classification fail closed for dispatch-bound rules. The admin editor preserves the binding and includes it in rule summaries and previews.

## Roles

The same `issuers` and `auth_methods` constraints can be set on each `roles.<name>` entry. They determine whether a claimed role may activate that role entry's permissions for `routes`; they do not change the role claim itself. In multi-provider deployments, constrain privileged role entries by issuer so an equal role string from another provider cannot grant route permissions. Existing role entries without identity constraints remain provider-agnostic for backward compatibility.

A `roles.<name>` entry may also carry a `description`: free text saying what the role is for, for the people who maintain the policy. It grants and restricts nothing. It must not be blank, must be at most 512 UTF-8 bytes, and must not contain control characters; omit it rather than sending an empty string. A gateway built before the field refuses any document that sets it, because a role entry's fields are closed.

In cluster mode the policy API therefore commits a document with a role description only while every live replica, draining ones included, advertises the `policy_role_descriptions` capability; until then the write is refused with `409` and reason `capability_not_advertised`, nothing is written, and the refusal is audited as `cluster.operation_refused`. A roster that cannot be read refuses the same write with `503`. Documents without role descriptions are unaffected. See [the compatibility protocol](../architecture/ha-state-model.md#operation-requirements-and-capability-advertisements-issue-426).

## Metadata

In policy v1, every `rules`, `routes`, `rate_limits` and `identity_mappings` element may carry a `metadata` object for the people who maintain and review the policy. Nothing in it is evaluated: an element decides the same with it and without it, and a `deprecated` rule still applies until it is disabled or removed. Every member is optional:

| Member | What it holds | Limit |
|---|---|---|
| `name` | What people call the element | 128 UTF-8 bytes, not blank, no control characters |
| `description` | What it is for | 512 UTF-8 bytes, not blank, no control characters |
| `owner` | The team or role answerable for it | 128 UTF-8 bytes, not blank, no control characters |
| `status` | `proposed`, `active` or `deprecated` | One of the three |
| `tags` | Your own evidence and control tags, such as `soc2:cc6.1` | 16 distinct tags of 1 to 64 ASCII letters, digits, `.`, `_`, `:`, `/` or `-`, starting with a letter or digit |

```json
{
  "id": "deny-bulk-export",
  "metadata": {
    "name": "Block bulk exports",
    "owner": "platform-security",
    "status": "active",
    "tags": ["soc2:cc6.1"]
  },
  "path": "/exports/**",
  "action": "deny"
}
```

Metadata is part of the policy document: it is returned to everyone who can read the policy and kept in its history, so put no secrets or personal data in it. Policy Studio edits it under each element's **Name, owner and tags**. The rule editor edits a rule's name, reason and owner under **About this rule**, and **Rules** shows them. A value outside its limits is refused as `element_metadata_invalid`, and a 0.x document that sets `metadata` as `member_requires_v1`. [`ggctl diff`](../semantic-diff.md) reports a change to it as `policy.element_metadata`, which is neutral. In cluster mode a document that carries it is committed only while every live replica advertises `policy_element_metadata`, as for role descriptions above.

## Rate limits

Rate-limit overrides in a policy's `rate_limits` array are also evaluated in document order, and the first matching entry wins. The shared policy evaluator selects the entry, over the same policy snapshot the authorization stage installed; the token buckets and their capacity stay with the limiter. Each entry may constrain `principal` with the same `roles`, `issuers`, `auth_methods`, and `principal_ids` matcher used by direct firewall rules; omit it or use `{}` to match every authenticated caller (overrides never apply to unauthenticated requests; see below). Each entry may also constrain `methods` and an absolute `path` pattern using the same whole-path anchored glob syntax as `rules[].path`: literal segments, `*`, `**`, and `{name}` captures.

The pattern is matched against the exact request path. Matching entries must set positive `requests_per_second` and positive `burst` values.

Rate limiting runs in two independent stages, not a fallback chain: a coarse, canonical-client-IP-keyed global lane ([`RATE_LIMIT_READ_*` and `RATE_LIMIT_WRITE_*`](../configuration.md#rate_limit_read_rps)) runs early, before authentication, and always applies to every request regardless of the policy. It never keys on raw cookies or other caller-rotatable identifiers.

A second, principal-keyed check runs after authentication and applies ONLY when the request has a validated `Principal` AND a `rate_limits` entry matches it — in that case the request must pass BOTH the global lane and the matching policy lane's bucket. Authenticated policy-lane buckets are keyed by issuer, authentication method, and principal ID, so equal subjects from different identity boundaries do not share a bucket.

A `rate_limits` override can therefore only add an additional constraint on top of the global lane for authenticated, matched requests; it can never loosen or replace the global lane, and it has no effect at all on unauthenticated requests or authenticated requests with no matching entry (those are governed by the global lane alone).

When a policy is loaded, an authenticated request whose path the policy evaluator does not accept is refused at this second stage with `403 {"error":"forbidden"}`, an `authz.denied` audit record and no bucket charged, because no entry can be selected for it: a path containing a percent-encoding (unless its route [accepts it](upstream-routes.md#paths-with-encoded-characters)), an empty or dot segment, a backslash or a semicolon (reason `unsafe_path`), or an asterisk-form target such as `OPTIONS *` (reason `policy_evaluation_error`).

Authorization refuses exactly these requests with the same answer and reason, so the response is unchanged; what changed is that such a request no longer spends a matching entry's burst, and so is never answered `429` instead. A selection the evaluator cannot complete is refused the same way, with `policy_evaluation_incomplete`; it never lets a request pass unmetered.

A policy installed while requests are in flight applies to the next request, with fresh buckets for its entries.

## Cluster and older releases

Nothing rewrites a policy file from one format to the other: moving to v1 is an explicit step, an edit or a call to the [conversion endpoint](policy-api.md#converting-a-0x-policy), and a release that predates v1 refuses a v1 document outright. In cluster mode (`STATE_BACKEND=postgres`) replicas of this release read and write both formats: each advertises document formats `0..1` and the `policy_document_v1` capability on the roster. Committing a v1 document is the gated operation `policy.document_v1`.

Every policy write that would commit one -- `PUT /v1{ADMIN_PREFIX}/policy`, a rollback to a v1 revision, the rule-management routes over a v1 policy (bound shadow promotion included), policy draft publication, and discovery suggestion acceptance -- first asks the cluster's operation gate, and commits only while every live replica, draining ones included, advertises the capability and a document range reaching format 1.

While a replica of an earlier release is live the write is refused with `409` and reason `capability_not_advertised`, nothing is written, and the refusal is audited as `cluster.operation_refused`; a roster that cannot be read refuses it with `503`. `POST /v1{ADMIN_PREFIX}/policy/validate` reports the same condition in advance as `document_format_unsupported_in_cluster`, which blocks only publication. Drafts, simulations and test runs take a v1 candidate in cluster mode as in standalone mode; only publication asks the roster.

A rollback to a 0.x revision asks nothing of the roster and commits that revision exactly as it was stored, at its original ETag. An earlier release never reads a v1 document as anything else: a running replica of one stops compiling the active revision and answers `/readyz` with `security_revision_not_compiled`, and a starting one refuses to start, until a 0.x document is active again, so the first committed v1 document is a [rollback cutoff](../deployment/postgres.md#the-rollback-cutoff) for those releases.

`gateway import-standalone` carries a v1 policy or policy history across only while no live replica of the target is one that cannot read format 1 ([the cutover](../deployment/cutover.md)).

Earlier releases refused a document with a `tool_argument` leaf with `typed_matchers_not_enforced`, and before that every rule condition and identity mapping the same way; that code is gone, and such a document is accepted wherever another v1 document is, subject to the cross-resource check of its pointers (`condition_pointer_ineligible`).

A 0.x document that sets either member is refused with `member_requires_v1`; earlier releases ignored a top-level `identity_mappings` member in a 0.x document with a warning, and this one refuses it rather than accept a document that asks for a mapping nothing applies.

Cluster mode judges a v1 document exactly as standalone mode does (above): its replicas serve identity mappings and every rule condition on the same lanes, so mapped-role mode and rule conditions are available in both modes.

Committing a document whose rules carry `conditions` in cluster mode is also the gated operation `policy.rule_conditions`, admitted only while every live replica advertises the `policy_rule_conditions` capability, and one whose conditions contain a `tool_argument` leaf is also `policy.tool_argument_conditions`, admitted only while every live replica also advertises `policy_tool_argument_conditions`, because a replica of an earlier release refuses such a document rather than serve it (see [PostgreSQL deployment](../deployment/postgres.md)).
