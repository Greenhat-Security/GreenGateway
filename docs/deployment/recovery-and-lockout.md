# Recovery and lockout

This guide covers environment mode (`GATEWAY_CONFIG_SOURCE` unset or
`environment`,
[configuration.md](../configuration.md#gateway_config_source)) in both state
backends: standalone (`STATE_BACKEND=sqlite`) and cluster
(`STATE_BACKEND=postgres`). The other values of that setting are described
under the same heading and are not covered here. It is a status view of main:
it says how admin access works, what the gateway refuses, and what an
operator can do when admin access is lost or a gateway will not start, using
only the commands and routes main has. It proposes no recovery credential and
no recovery route. Each section ends with the tests that check its
statements, and the [last section](#not-covered-by-tests) lists the
statements that rest on code or configuration alone.

## How admin access works today

A caller reaches the admin API with a credential from a configured provider
([AUTH_PROVIDERS](../configuration.md#auth_providers)), a browser session
from the admin login
([ADMIN_LOGIN_PROVIDER](../configuration.md#admin_login_provider)) or a
service token (kept in
[SERVICE_TOKEN_SQLITE_PATH](../configuration.md#service_token_sqlite_path)
in standalone mode and in the database in cluster mode,
[service tokens](postgres.md#service-tokens)). Each admin route then checks
the permissions it requires against the roles of the policy: `POLICY_FILE`
in standalone mode, the database in cluster mode. There is no
built-in or bootstrap administrator; an administrator is whoever the policy's
roles grant the admin permissions to.

Whether the admin API can be reached at all is decided by these settings, each
defined under its own heading:
[ADMIN_LISTEN_ADDR](../configuration.md#admin_listen_addr),
[ADMIN_TLS_CERT_FILE](../configuration.md#admin_tls_cert_file),
[ADMIN_TLS_KEY_FILE](../configuration.md#admin_tls_key_file),
[ADMIN_CLIENT_CERT_MODE](../configuration.md#admin_client_cert_mode),
[ADMIN_CLIENT_CERT_CA_FILE](../configuration.md#admin_client_cert_ca_file),
[ADMIN_CLIENT_CERT_CRL_FILE](../configuration.md#admin_client_cert_crl_file),
[ADMIN_PREFIX](../configuration.md#admin_prefix),
[ADMIN_LOGIN_PROVIDER](../configuration.md#admin_login_provider),
[ADMIN_SESSION_MODE](../configuration.md#admin_session_mode),
[AUTH_ENABLED](../configuration.md#auth_enabled),
[AUTH_EXEMPT_PATHS](../configuration.md#auth_exempt_paths),
[AUTH_PROVIDERS](../configuration.md#auth_providers),
[RBAC_EXEMPT_PATHS](../configuration.md#rbac_exempt_paths) and
[POLICY_FILE](../configuration.md#policy_file). An invalid `ADMIN_PREFIX`, an
`ADMIN_LOGIN_PROVIDER` that names no configured provider, and an OIDC admin
login whose discovery lacks the token endpoint each fail startup.

What a locked-out caller sees:

- No credential: `401`.
- A standalone gateway with no `POLICY_FILE` has no roles to check, so the
  admin APIs answer `404` with an error naming the API and saying it
  "requires POLICY_FILE to be configured" (for example the audit,
  configuration, MCP client and status APIs).
- A caller whose roles lack the route's permission: `403`
  `{"error":"forbidden"}`.

**Verified by:** `gateway/src/config_tests.rs#invalid_admin_prefix_values_are_rejected`; `gateway/src/config_tests.rs#admin_login_provider_collects_static_validation_problems`; `gateway/src/config_tests.rs#admin_login_provider_must_reference_existing_provider`; `gateway/src/admin_identity_app_tests.rs#admin_oidc_login_provider_requires_discovered_authorize_and_token_endpoints`; `gateway/src/admin_config_app_tests.rs#config_capabilities_require_a_principal_a_policy_and_the_permission`; `gateway/src/admin_observability_app_tests.rs#audit_and_status_principals_without_policy_return_not_configured`

## What the gateway refuses

**A policy that locks administrators out.** A policy write
(`PUT /v1{ADMIN_PREFIX}/policy`) whose candidate leaves no principal able to
write the policy, or takes that permission from the publisher, is refused with
`400` and the findings `policy_write_unreachable` and
`publisher_policy_write_lost`. Nothing is written: the file and the live
policy stay as they were, and the refusal is audited as
`policy.publication_refused`. Policy validation reports the same two findings
before anything is published. Publishing a draft runs the same checks and is
refused the same way; the draft is kept.

**A configuration the gateway cannot start with.** A startup refusal is
printed to standard error and the process exits unsuccessfully. On main,
`AUTHORITY_EVIDENCE_DURABILITY=required` refuses to start in either mode
([configuration.md](../configuration.md#authority_evidence_durability)), and
that refusal exits with status `1`.

**Verified by:** `gateway/src/admin_policy_app_tests.rs#policy_validate_reports_lockout_for_the_caller_and_everyone`; `gateway/src/admin_policy_app_tests.rs#policy_put_refuses_an_administrator_lockout_without_writing_and_audits_it`; `gateway/src/admin_policy_drafts_tests.rs#publishing_a_draft_runs_the_cross_resource_checks_of_every_policy_write`; `gateway/tests/audit_durability_startup.rs#the_default_refuses_a_standalone_gateway_with_no_audit_store_of_record` (non-zero exit, standard error names `AUDIT_DURABILITY` and `AUDIT_SQLITE_PATH`); `gateway/tests/audit_durability_startup.rs#required_authority_evidence_exits_before_writing_anything` (exit status `1`, standalone and, with the `postgres` feature, cluster)

## Standalone (`STATE_BACKEND=sqlite`)

The live policy is the file `POLICY_FILE` names, and every policy write
through the admin API persists to it
([POLICY_FILE](../configuration.md#policy_file)). An edit to `POLICY_FILE`
is picked up by the file watcher or, on Unix, by `SIGHUP`; an invalid file
leaves the running policy in place; a change to the `egress` section waits
for a restart. A hand edit runs no lockout check and writes no history
version.

After a restart, wait for `/startupz` and then `/readyz`
([lifecycle probes](production-data-plane.md#lifecycle-probes)) before
returning traffic.

**Verified by:** `gateway/src/middleware/rbac_tests.rs#file_watch_reload_applies_valid_policy_update`; `gateway/src/middleware/rbac_tests.rs#file_watch_invalid_update_keeps_old_policy_and_accepts_later_valid_update`; `gateway/src/middleware/rbac_tests.rs#reload_rejected_when_egress_section_changes`

## Cluster (`STATE_BACKEND=postgres`)

The database is the policy authority. Cluster mode refuses a `POLICY_FILE`
at startup, so there is no file to edit; policy history and rollback exist
only through the admin routes
([the policy control plane](postgres.md#the-policy-control-plane)).

A replica whose database has no active policy fails startup, and so does one
whose active document it cannot enforce (one that fails the proxy-route
check against the replica's configuration). Separately, a replica whose
static-configuration fingerprint disagrees with a live member starts but is
not admitted to readiness until that member drains or goes stale
([membership and maintenance](postgres.md#membership-and-maintenance)).

These one-shot commands exist for a cluster, each documented in
[postgres.md](postgres.md):

- `gateway migrate check|up` checks or applies the schema
  ([schema migrations](postgres.md#schema-migrations)).
- `gateway cluster-members` lists each member as `starting`, `ready`,
  `draining` or `stale`.
- `gateway revoke-jwt` records a JWT revocation
  ([JWT revocations](postgres.md#jwt-revocations)); it requires
  `STATE_BACKEND=postgres`.
- `gateway import-standalone` imports a standalone deployment into an empty
  cluster namespace and refuses a namespace that already holds authoritative
  state, except that `--apply --resume` continues an interrupted import and
  skips the sections it already committed ([the standalone-to-cluster
  import](postgres.md#the-standalone-to-cluster-import)).

**Verified by:** `gateway/src/config_tests.rs#postgres_mode_rejects_writable_local_authority_settings`; `gateway/src/storage/migrations.rs#cli_arguments_are_parsed_or_refused` (the `check` and `up` arguments); `gateway/src/storage/contract_tests.rs#readiness_is_refused_on_fingerprint_mismatch_and_granted_on_agreement` (needs PostgreSQL; runs in `postgres-foundation-pg`); `gateway/src/import/tests.rs#a_non_empty_namespace_refuses_the_import` (needs PostgreSQL; runs in `postgres-foundation-pg`); `gateway/src/import/tests.rs#the_default_mode_is_a_dry_run_and_apply_resume_are_explicit`; `gateway/tests/ha/import_drill.rs#an_interrupted_apply_resumes_to_the_state_a_clean_apply_reaches` (needs PostgreSQL; runs in `ha-release-gate`)

## Restoring from a backup

- Standalone: [standalone backup](../standalone-backup.md) and
  [standalone disaster recovery](standalone-disaster-recovery.md).
- Cluster: [backup and recovery](backup-and-recovery.md) and
  [disaster recovery](disaster-recovery.md).
- Going back from cluster to standalone:
  [the rollback boundary](rollback-boundary.md).

**Verified by:** links only; each linked page names its own checks.

## What does not exist

No `gateway` one-shot command changes an existing active policy
(`gateway/src/bootstrap/commands.rs` lists `healthcheck`, `migrate`,
`revoke-jwt`, `jwt-revocations-cleanup`, `rate-limit-buckets-cleanup`,
`cluster-members`, `maintenance-run` and `import-standalone`, and
`import-standalone` never replaces a policy already present: a section that
already holds something else is refused); in cluster mode a policy version
is restored only through the admin rollback route. There is no
recovery credential. The offline `ggctl ledger` commands work on a
configuration ledger, which no gateway on main reads
([configuration-ledger.md](../configuration-ledger.md), status line).

**Verified by:** none; read from the code (see [Not covered by tests](#not-covered-by-tests))

## Not covered by tests

These statements rest on code or configuration that no test asserts:

- Startup failures reach standard error: a refused configuration is printed
  and the process exits `1` (`gateway/src/bootstrap.rs`), and any other
  startup error is printed as `Error: ...` with each `caused by:` line and
  ends with a failure exit status (`gateway/src/main.rs`).
- No bootstrap or built-in admin credential exists in `gateway/src`.
- The credentials that reach the admin API (a provider credential, an admin
  login session or a service token) and where service tokens are kept in
  each mode ([configuration.md](../configuration.md),
  [service tokens](postgres.md#service-tokens)).
- An OIDC admin login whose discovery lacks the authorization endpoint fails
  startup (`gateway/src/bootstrap/identity.rs`).
- On Unix, a `SIGHUP` triggers the same policy reload as the file watcher
  (`gateway/src/middleware/rbac.rs`).
- A file-watcher or `SIGHUP` reload runs parsing, the proxy-dispatch check
  and the egress comparison only, not the cross-resource or lockout checks
  (`gateway/src/middleware/rbac.rs`), and policy history records admin API
  writes only ([POLICY_FILE](../configuration.md#policy_file)).
- A cluster replica with no active policy fails startup
  (`gateway/src/bootstrap/cluster_preflight.rs`), and so does one whose active
  document fails the proxy-route check
  (`gateway/src/bootstrap/gateway_app.rs`).
- The member states `gateway cluster-members` prints, `revoke-jwt` requiring
  `STATE_BACKEND=postgres`, the list of one-shot commands, and that none of
  them changes an existing active policy
  (`gateway/src/bootstrap/commands.rs`).
- `gateway import-standalone` refuses a section that already holds something
  other than what it imports (`section_conflict`,
  `gateway/src/import/sections.rs`).
