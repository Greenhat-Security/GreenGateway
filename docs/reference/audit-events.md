# What each audit event contains

The fields inside `payload`, for the events most teams parse. The fields around it, such as `actor` and `request_id`, are the same for every event. See [one event](../audit-and-siem.md#one-event).

- **Expect more fields.** The [JSON schema](../schemas/audit_event.v0.schema.json) does not fix what is in `payload`, and a release may add to it. Ignore what you don't know.
- **A field that does not apply is absent or `null`.** Handle both.
- **Looking for one event?** [Every event](#every-event) is listed at the end, with what it means.

## Sign-in

| Event | Fields |
| --- | --- |
| `auth.success` | `user_id`, `auth_mode`, `path` |
| `auth.failure` | `path`, `reason`: `missing_credential`, or the check that failed, such as `token expired` |
| `admin_login.transaction` | `phase`: such as `completion`, `token_session` or `logout`. `outcome`, `reason` |
| `admin_session.ended` | `subject`, `issuer`: whose sessions. `ended`: how many. `session_ids`: the first of them |

`auth_mode` is, for example, `bearer_token`, `session_cookie` or `service_token`.

**Reasons in words.** Most reasons in the audit log are codes, such as `missing_permission`. The `reason` of `auth.failure` is a code only for a missing credential. For a credential that was refused it is a short sentence:

| `reason` | Usually means |
| --- | --- |
| `token expired`, `token is not valid yet` | The token is old, or a clock is wrong |
| `token issuer does not match` | The token is from another identity provider, or `issuer` in `AUTH_PROVIDERS` is wrong |
| `token audience does not match` | The token was made for another application |
| `token audience does not name this MCP endpoint` | The token is good for the API, but not for `/mcp` |
| `unknown kid`, `invalid token signature`, `token algorithm does not match its signing key` | The token was signed with a key the gateway does not know or accept |
| `token type is not an access token` | An ID token was sent, for example |
| `malformed token`, `invalid token`, `token has no usable exp claim` | It is not a token the gateway can read |
| `service token is revoked` | Someone revoked it under **Tokens** |

The **Reason** filter and the API's `reason` take codes only. To find these, filter by the event type `auth.failure`.

**A refused browser request (CSRF).** A `POST`, `PUT`, `PATCH` or `DELETE` that carries no bearer token needs a matching CSRF cookie and header, or it gets `403` with `csrf token missing or invalid`. It has no event of its own. Look for an `http.request_observed` with `status` 403 where both `auth_outcome` and `policy_decision` are `not_evaluated`. On the admin sign-in addresses there is also an `admin_login.transaction` with `reason` `csrf_rejected`.

## Policy decisions

| Event | Fields |
| --- | --- |
| `authz.allowed` | `method`, `path`, `path_prefix`: the route that matched. `permission`: the one it needed |
| `authz.denied` | `method`, `path`, `reason`. A route adds `path_prefix` and `permission`. A rule adds `matched_rule_id` |
| `authz.would_deny` | The same as `authz.denied`. The request was let through, unless an `authz.denied` with the same `request_id` follows |

When the request comes from a tool, a denial also has `tool_name` and `invocation_source`, which is `mcp` for an agent.

## Requests

`http.request_observed` is written when a request ends, and is the one to build dashboards on.

| Field | Meaning |
| --- | --- |
| `method`, `path`, `status`, `latency_ms` | The request and its result |
| `request_host` | The host the caller asked for |
| `auth_outcome`, `auth_reason` | Whether the caller was identified, and why not |
| `policy_decision`, `policy_reason`, `matched_rule_id` | What the policy decided, and by which rule |
| `rate_limited` | `true` when the gateway's rate limiter refused the request. `policy_reason` is then `rate_limited`, and `actor` is `null`, because the limiter runs before sign-in |
| `client_request_id` | The `X-Request-Id` the caller sent, if it sent one valid value. It is not unique and proves nothing about the caller |
| `path_prefix`, `permission` | The route that matched |
| `policy_decision_facts` | The same decision in detail, for tools that replay it |
| `upstream_route_id`, `upstream_pool_id`, `upstream_endpoint_id`, `upstream_origin` | Which API it went to |
| `upstream_status`, `upstream_latency_ms`, `upstream_attempts` | What the API answered, how fast, and each try |
| `tool_name`, `invocation_source`, `endpoint_template`, `reason`, `schema_mismatch` | Only for a tool call |

A tool call makes more than one of these events with the same `request_id`: one for the request to `/mcp`, and one for the tool. Count only one of them.

## Tool calls

| Event | Fields |
| --- | --- |
| `tool.invoke_start` | `tool_name`, `invocation_source`, `outcome`: `started`. `policy_decision_facts` |
| `tool.invoke_success` | `tool_name`, `invocation_source`, `outcome`: `success` |
| `tool.invoke_failure` | `tool_name`, `invocation_source`, `outcome`: `failure`. `reason`: such as `timeout` or `cancelled` |
| `tool.invoke_rejected` | `tool_name`, `invocation_source`, `outcome`: `rejected`. `reason`: such as `role_not_allowed`. `policy_decision_facts` |
| `tool.upstream_request` | `tool_name`, `invocation_source`, `method`, `path_template`, `outcome`, `upstream_status`, `latency_ms`. `connection_id` when the tool uses a Connection |

`path_template` is the path before arguments are filled in, such as `/orders/{order_id}`.

## Policy changes

| Event | Fields |
| --- | --- |
| `policy.changed` | `changed_sections`: such as `["rules"]`. `diff_summary`: what was done, with the `rule_id`. `before` and `after`: how many entries each section had. `risks`: warnings about the new policy. `approval`: `approval_id`, `requested_by` and `approved_by`, when a second person approved it |
| `policy.file_reloaded` | `policy_file`, `trigger`, `outcome`, `previous_etag`, `etag`, `policy_id`, `default_action`, and the number of `roles`, `routes` and `rules`. Also `previous_default_action`, `previous_roles`, `previous_routes` and `previous_rules` |
| `policy.file_reload_failed` | `policy_file`, `trigger`, `outcome`, `reason` |
| `policy.approval_requested`, `policy.approval_approved`, `policy.approval_rejected`, `policy.approval_withdrawn` | `approval_id`, `action`: such as `rule_deleted`. `requested_by`, `base_etag`, `candidate_etag` |

### What a policy change did

`policy.changed` and `policy.file_reloaded` also hold `changes`. It says how much of each section changed, and names rules and routes by their `id`. It never holds a role, permission, path or host. To see those, open **History**.

```json
"changes": {
  "rules": {
    "added": 0, "removed": 0, "changed": 1, "added_ids": [], "removed_ids": [],
    "changed_rules": [{ "id": "block-vault", "changed_fields": ["enabled"] }]
  },
  "access_changes": [{ "code": "deny_rule_no_longer_denies", "count": 1 }]
}
```

**Alert on `access_changes`.** It lists each way the change can let more through, and is empty when the gateway can tell that the change only tightens:

| Code | What happened |
| --- | --- |
| `default_action_allows` | Requests that nothing matches are now allowed |
| `enforcement_only_reports`, `route_only_reports` | The policy, or a route, now records refusals and lets the requests through |
| `role_granted_every_permission` | A role got `*` |
| `role_added`, `role_gained_permissions`, `role_open_to_more_callers` | A role is new, has more permissions, or accepts more issuers or sign-in methods |
| `deny_rule_no_longer_denies` | A deny rule was removed, switched off or turned into another action |
| `deny_rule_matches_differently`, `allow_or_shadow_rule_added_or_widened`, `rules_reordered` | A rule changed in a way that may let other requests through |
| `route_added`, `route_permission_changed`, `route_matches_differently`, `routes_reordered` | A route is new, asks for another permission, matches other requests, or is read in another order |
| `tool_open_to_any_role` | Any role may call a tool |
| `tool_made_callable`, `tool_callable_by_more_roles` | A tool is new or switched on, or more roles may call it |
| `identity_mappings_changed`, `egress_changed` | The rules that give people roles, or the hosts the gateway may call, changed in any way |

`sections_without_detail` names other sections that changed: `identity_mappings`, `egress` and `rate_limits`. Compare those in **History**. A list stops at 50 entries, and then `truncated` is `true`.

The person who did it is the event's `actor`. The two reload events have none, because the change was made on the host.

## Tokens, Connections and tools

| Event | Fields |
| --- | --- |
| `service_token.changed` | `action`, `token_id`, `token_name`, `token_prefix`, `scopes`, `created_by`. `expires_at` and `revoked_at` when set |
| `connection.changed`, `connection.credential_changed` | `action`, `connection_id`, `kind`, `source`, `enabled`, `authentication`, `changed_fields`, `revisions` |
| `connection.secret_changed` | `action`, `resource`, `secret_id`, `provider`, `purpose`, `version`, `dependency_count` |
| `tool_registry.loaded` | `outcome`, `tool_count`, `tools_file` |
| `tool_registry.changed` | `action`, then what fits it: `connection_id`, `registered_tool_names`, `tool_count`, `added_count`, `changed_count`, `removed_count`, `outcome`, `reason` |

No event holds a token or a secret's value. `token_prefix` is the start of a token, to recognise it by.

## The gateway itself

| Event | Fields |
| --- | --- |
| `gateway.startup` | `version`, `listen_addr`, `listen_scheme`, `grpc_listen_addr`, `tls_min_version` |
| `gateway.shutdown_completed` | `duration_ms` |
| `audit.integrity_failed` | `outcome`, `first_failure`, `events_checked`, `events_before_chain`, `pruned_through`. The actor ran the [check](../audit-and-siem.md#tamper-evident-audit-log) |
| `config.activated` | `source_mode`, `api_version`, `source_digest`, `semantic_digest`, `revision`. An edit adds `parent`, `changed_sections` and `risk_codes` |
| `config.revision_staged`, `config.rolled_back` | `revision`, `parent`, `plan`, `api_version`, `changed_sections`, `risk_codes`, `restart_pending`. A rollback adds `rollback_of` |
| `upstream.health_state_changed` | `pool_id`, `endpoint_id`, `state`, `reason`, `source` |
| `upstream.stream_terminated` | `pool_id`, `endpoint_id`, `mode`, `outcome`, `status`, `duration_ms`, `bytes_sent`, `bytes_received`, `attempt_count`, `time_to_headers_ms`, `time_to_first_byte_ms` |

`signal.opened` holds `id`, `signal_type`, `target`, `explanation`, `evidence` and `state`. It appears on the [live stream](audit-api.md) only.

## Every event

All the values of `event_type`, by what they are about. Those in **bold** are the ones to start with.

**Sign-in and decisions**

| Event | Recorded when |
| --- | --- |
| **`auth.success`**, **`auth.failure`** | A credential was accepted or refused |
| **`authz.allowed`**, **`authz.denied`**, `authz.would_deny` | The policy decided. `would_deny` is a refusal that was only recorded |
| `authz.revision_check_failed` | A gateway in a cluster could not confirm that its policy is current, so it refused the request |
| `admin_login.transaction`, `admin_session.ended` | Someone signed in to the admin UI or out of it, or an administrator ended a person's sessions |
| **`http.request_observed`** | A request ended |

**Policy**

| Event | Recorded when |
| --- | --- |
| **`policy.changed`** | A new policy is live |
| **`policy.file_reloaded`**, `policy.file_reload_failed` | The policy file was changed on the host, and accepted or not |
| `policy.approval_requested`, `policy.approval_approved`, `policy.approval_rejected`, `policy.approval_withdrawn` | A change waits for a second person, and the outcome |
| `policy.publication_refused`, `policy.shadow_transition_refused` | A change was refused, for example because it would lock out every administrator, or because the evidence for ending a shadow rule was out of date |
| `policy.draft_changed`, `policy.draft_published`, `policy.draft_publish_refused` | Work on a draft. Only `draft_published` changes the live policy |
| `suggestion.generated`, `suggestion.lifecycle_changed`, `policy.suggestion_drafted` | A rule was suggested, accepted or dismissed, or put in a draft |
| `policy.tests_changed`, `policy.tests_run`, `policy.simulation_run` | The stored tests changed, or tests or a simulation ran |
| `policy.replay_started`, `policy.replay_completed`, `policy.replay_cancelled`, `policy.replay_failed`, `policy.replay_interrupted` | A replay of past traffic |
| `policy.analysis_run`, `policy.analysis_suppression_created`, `policy.analysis_suppression_withdrawn`, `policy.analysis_suppression_refused` | The policy was analysed, or a finding was hidden or shown again |
| `policy.evidence_exported`, `policy.evidence_retrieved`, `policy.evidence_attested` | An evidence package was made, read again or signed |

**Tools and agents**

| Event | Recorded when |
| --- | --- |
| **`tool.invoke_rejected`** | A tool call was refused |
| `tool.invoke_start`, `tool.invoke_success`, `tool.invoke_failure` | A tool ran |
| `tool.upstream_request` | A tool called its API |
| `tool.composite_completed` | A tool made of several steps finished |
| `tool.playground_output_rejected`, `tool.transform_warning` | An answer was not shown in the playground, or could not be fully converted |
| `tool_registry.loaded`, `tool_registry.changed`, `tool_registry.reload_failed` | The published tools were read, changed, or could not be read again |

**Tokens and Connections**

| Event | Recorded when |
| --- | --- |
| **`service_token.changed`** | A service token was issued, rotated or revoked |
| `service_token.delegation_rejected` | Someone asked for a token with roles they may not pass on |
| `connection.changed`, `connection.credential_changed`, `connection.secret_changed` | A Connection or its credential was changed |
| `connection.tested`, `connection.refreshed` | A Connection was tested, or its list of tools read again |
| `connection.secret_resolution_failed`, `connection.oauth_token_refresh` | A secret could not be read; an OAuth token was fetched |
| `connection.caller_assertion`, `connection.delegated_token_exchange`, `connection.google_delegation_token` | An API was called [as a user](../connections/per-caller-credentials.md) |
| `connection.delegated_token_purge`, `connection.delegated_token_revocation` | A person's stored tokens were deleted here, or revoked at their issuer |
| `connection.mutation_approval` | A change prepared for approval moved on |
| `connection.unsafe_method_rejected` | A call was refused because of its HTTP method |

**The gateway and its upstreams**

| Event | Recorded when |
| --- | --- |
| `gateway.startup`, `gateway.ready`, `gateway.shutdown_started`, `gateway.shutdown_completed`, `gateway.shutdown_forced` | The gateway started or stopped. `forced` means it ran out of time |
| **`audit.integrity_failed`** | A check found that the stored log was changed |
| `config.activated`, `config.revision_staged`, `config.rolled_back`, `config.exported` | The configuration was put to use, changed, restored or exported |
| `diagnostic.run` | Someone ran the connection checks |
| `inbound_tls.reloaded`, `inbound_tls.reload_failed` | A new TLS certificate was read, or could not be |
| `cluster.operation_refused`, `cluster.contract_fence_raised`, `cluster.contract_fenced` | A replica's version is too old for a feature that is in use |
| `authority_event.keyring_loaded`, `authority_evidence.operation_refused` | The [authority evidence](../authority-evidence.md) setting took effect, or refused a change |
| `upstream.health_state_changed`, `upstream.circuit_state_changed`, `upstream.retry_exhausted` | An API server stopped or started taking traffic, or every retry failed |
| `upstream.stream_terminated`, `upstream.grpc_call`, `upstream.websocket_handshake`, `upstream.websocket_closed` | A long response, a gRPC call or a WebSocket |
| `upstream.admin_cookie_rejected`, `upstream.cookie_session_delegation`, `upstream.research_export_admission` | An API tried to set an admin cookie; a browser session was passed on, or not; an export was refused because another one was running |

**Traffic**

| Event | Recorded when |
| --- | --- |
| `signal.opened`, `signal.lifecycle_changed` | Something in the traffic changed; someone acknowledged or dismissed it. `signal.opened` is on the live stream only |
| `traffic.endpoint_review_changed` | Someone marked an endpoint as reviewed |
