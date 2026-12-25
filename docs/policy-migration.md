# Policy v1 and mapped-role migration

This guide takes an operator from a 0.x policy document to policy v1, from
claimed roles to mapped-role mode, and back again. It states what main does
today and cites the code, documents and tests each statement rests on. The
decisions of record are in
[ADR-0004](adr/0004-policy-studio-authority-and-evidence.md#rollout-and-migration),
and the full rules are under
[Policy file](reference/policy-file.md) and [Policy admin API](reference/policy-api.md).
A step this guide describes but no test exercises is marked **documented, not
tested**; the same list closes the guide and the
[verification ledger](testing/issue-243-verification.md) carries it too.

## What changes in v1

- Dispatch is exact. A document whose `schema_version` is exactly `1.0.0` is
  policy v1; any other version starting with `0.` is the original 0.x format;
  anything else, `1.0`, `1.0.1` and `1.1.0` included, is refused
  (`gateway-config/src/rbac/policy_document.rs` `PolicySchema::of_version`).
  Verified by `gateway/src/rbac/policy_document_tests.rs#only_exactly_1_0_0_dispatches_to_v1`.
- A v1 document authorizes the same requests the same way as the 0.x
  document with the same members. What v1 adds is identity and strictness:
  every rule, route and rate override carries a unique `id`; unknown members,
  repeated member names and `null` members are errors; the document is at
  most 1 MiB with bounded numbers, so it has one canonical form. Verified by
  `gateway/src/rbac/policy_document_tests.rs#a_v1_document_authorizes_exactly_as_the_v0_document_with_the_same_members`.
- Identity mappings and rule conditions exist only in v1. A 0.x document
  that sets either is refused with `member_requires_v1`. Verified by
  `gateway/src/rbac/policy_document_tests.rs#a_v0_document_cannot_carry_identity_mappings_or_conditions`.
- A 0.x document is read exactly as before, and nothing rewrites a policy
  from one format to the other: startup, reload and replacement read each
  document under the schema it names. Verified by
  `gateway/src/rbac/policy_document_tests.rs#every_repository_v0_document_still_reads_unchanged`.
- A release that predates v1 refuses a v1 document outright
  ([Policy file](reference/policy-file.md#policy-v1)). Such a release
  is not in this repository, so no test here shows it.

## Converting

1. Convert. In Policy Studio, **Convert to policy v1** on a 0.x draft calls
   the gateway and lists what changed (verified by
   `admin-ui/src/views/PolicyStudioView.test.tsx#converts a 0.x draft through the gateway and lists what changed`).
   The same conversion is `POST /v1{ADMIN_PREFIX}/policy/convert`
   (`gateway/src/admin_policy.rs` `policy_convert_endpoint`, using
   `gateway/src/rbac/policy_conversion.rs` `convert_v0_source`). It needs
   `admin:policy:read`, persists nothing, changes nothing live and emits no
   `policy.changed`. Verified by
   `gateway/src/admin_policy_app_tests.rs#policy_convert_returns_the_v1_document_without_changing_the_live_policy`
   and, for the refusals (no permission, a document that is already v1 or is
   not a convertible 0.x document),
   `gateway/src/admin_policy_app_tests.rs#policy_convert_refuses_without_permission_or_a_convertible_document`.
2. Read the `changes` list. Ids follow fixed rules: a rule keeps its
   effective id (its `id`, or its zero-based index) when that is a valid,
   unused v1 id, so its audit history, hit counts and shadow review stay its
   own; any other rule, and every route and rate override, gets `rule-N`,
   `route-N` or `rate-limit-N`. A `rule_id_replaced` entry means that rule's
   audit attribution changes to the new id. The rules and codes are listed
   under [Converting a 0.x policy](reference/policy-api.md#converting-a-0x-policy). Verified by
   `gateway/src/rbac/policy_conversion_tests.rs#golden_fixtures_convert_to_the_pinned_documents_ids_and_digests`.
3. Rely on parity, within its stated reach. A conversion is refused unless
   its v1 document, read back by the v1 reader, is the policy the 0.x reader
   read apart from `schema_version` and the added ids; the golden and
   repository policies decide identically before and after conversion
   through the shared evaluator. Verified by
   `gateway/src/rbac/policy_conversion_tests.rs#every_golden_and_repository_policy_decides_identically_after_conversion`
   (ledger row V-EVAL-05).
4. Validate before replacing. Conversion does not check the document
   against this deployment, so send the result to
   `POST /v1{ADMIN_PREFIX}/policy/validate`, or edit it as a draft, before
   any write.
5. Keep the 0.x source document. It is what you roll back to (ADR-0004:
   "Rollback retains the last compatible v0 source document"), and a release
   that predates v1 refuses the v1 document.

## Cluster mode

With `STATE_BACKEND=postgres`, committing a v1 document is a gated
operation. Every write that would commit one asks the cluster's operation
gate first (`gateway/src/admin_policy.rs` `policy_document_operations`,
capabilities in `gateway/src/storage/compatibility.rs`): `PUT`, a rollback to
a v1 revision, the rule-management routes over a v1 policy, draft
publication and suggestion acceptance. The gate admits the write only while
every live member, draining members included, advertises:

| Operation | Capability | Asked when the document |
|---|---|---|
| `policy.document_v1` | `policy_document_v1`, with a document range reaching format 1 | is v1 |
| `policy.rule_conditions` | `policy_rule_conditions` | is v1 and a rule carries `conditions` |
| `policy.tool_argument_conditions` | `policy_tool_argument_conditions` | is v1 and a condition has a `tool_argument` leaf |
| `policy.element_metadata` | `policy_element_metadata` | is v1 and a rule, route, rate override or identity mapping carries `metadata` |
| `policy.role_descriptions` | `policy_role_descriptions` | gives a role a `description` (either format) |
| `policy.rule_case_insensitive` | `policy_rule_case_insensitive` | has a deny rule that sets `case_insensitive` (either format) |

The [gated operations table](deployment/postgres.md#gated-operations) is the
operator reference. While a member lacks a capability:

- the write is refused with `409` and reason `capability_not_advertised`,
  nothing is written, and the refusal is audited as
  `cluster.operation_refused`;
- `POST /v1{ADMIN_PREFIX}/policy/validate` reports
  `document_format_unsupported_in_cluster` in advance, which blocks
  publication only; drafts, simulations and test runs still take a v1
  candidate;
- `gateway import-standalone` refuses to carry a v1 policy or history across
  (`target_operation_refused`);
- a rollback to a 0.x revision asks nothing for the v1 format or for
  conditions, but a 0.x revision that gives a role a `description` still
  asks `policy.role_descriptions`, and is refused with `409`
  `capability_not_advertised` while a live member lacks
  `policy_role_descriptions` (`policy_document_operations` in
  `gateway/src/admin_policy.rs`; not tested for a rollback).

Verified by
`gateway/src/storage/compatibility_tests.rs#policy_document_v1_waits_for_every_live_member_to_read_format_one`,
`gateway/src/storage/compatibility_tests.rs#policy_rule_conditions_wait_for_every_member_built_before_enforced_conditions`,
`gateway/src/storage/compatibility_tests.rs#policy_tool_argument_conditions_wait_for_every_member_built_before_the_leaf`,
`gateway/src/storage/compatibility_tests.rs#policy_element_metadata_waits_for_every_member_built_before_the_member`
and `gateway/src/import/tests.rs#a_standalone_policy_v1_document_loads_live_or_in_history_and_is_gated`,
which need no database, and, through the policy API against PostgreSQL (CI
job `postgres-foundation-pg`),
`gateway/src/admin_policy_app_tests.rs#cluster_policy_v1_documents_wait_for_every_live_member_to_read_them`,
`gateway/src/admin_policy_app_tests.rs#cluster_policy_rule_conditions_wait_for_every_live_member`,
`gateway/src/admin_policy_app_tests.rs#cluster_policy_tool_argument_conditions_wait_for_every_live_member`,
`gateway/src/admin_policy_app_tests.rs#cluster_policy_element_metadata_waits_for_every_live_member`,
`gateway/src/admin_policy_app_tests.rs#cluster_policy_role_descriptions_wait_for_every_live_member`
and `gateway/src/import/tests.rs#a_policy_v1_import_with_rule_conditions_waits_for_every_live_member_to_enforce_them`.

The first committed v1 document is a
[rollback cutoff](deployment/postgres.md#the-rollback-cutoff) for builds that
cannot read format 1; see [Rolling back](#rolling-back).

## Moving to mapped roles

Mapped-role mode is a v1 feature: an `identity_mappings` member, present even
when empty, selects it ([Policy file](reference/policy-file.md#identity-mappings-and-conditions);
[evaluation parity](architecture/policy-evaluation-parity.md)). In it:

- A principal holds exactly the internal roles the mappings that apply to it
  grant. Its claimed roles (the provider's role claim, or a service token's
  scopes) are only attributes a mapping may test. Verified by
  `gateway/src/middleware/rbac_identity_mapping_tests.rs#the_management_lane_grants_exactly_the_mapped_roles_permissions`
  and `gateway/src/middleware/rbac_identity_mapping_tests.rs#every_tool_lane_answers_exactly_as_the_kernel_with_the_verified_organization`.
- Every mapping is issuer-bound, and a service token carries no issuer, so a
  service token holds no internal role. Verified by
  `gateway/src/rbac/policy_resources_tests.rs#mapped_role_mode_strips_a_service_token_writer`.
- An organization is the one the principal's own provider verified; it is
  never read from a request header. Verified by
  `gateway/src/middleware/rbac_identity_mapping_tests.rs#an_organization_like_header_changes_no_role`.

Two cross-resource checks refuse a publication that would lock
administrators out (see
[Checking a policy](reference/policy-api.md#checking-a-policy)):

- `policy_write_unreachable`: the live policy lets some principal hold
  `admin:policy:write` and the candidate lets none, for example a move to
  mapped-role mode that maps no writer, or leaves only service tokens holding
  it. Verified by
  `gateway/src/rbac/policy_resources_tests.rs#mapped_role_mode_that_maps_no_writer_cannot_be_published`.
- `publisher_policy_write_lost`: the caller can replace the live policy but
  could not replace the candidate. Verified by
  `gateway/src/rbac/policy_resources_tests.rs#a_publisher_who_would_lose_policy_write_is_told_what_refuses_it`
  and `gateway/src/rbac/policy_resources_tests.rs#a_publisher_is_judged_by_the_roles_the_candidates_mappings_grant_it`.

Steps:

1. Start a draft of the v1 policy. In **Edit > Identity mappings**, choose
   **Use identity mappings**.
2. Add a mapping for every operator population: its issuer, the internal
   roles it grants, and any subject, organization, claimed-role or scope
   lists that narrow it.
3. Validate the draft. Resolve every `policy_write_unreachable` and
   `publisher_policy_write_lost` finding before going further, and read the
   warnings: an `issuer_not_configured` warning at
   `/identity_mappings/N/issuer` means no authentication source of this
   gateway stamps that issuer, so the mapping grants nothing, and an
   `admin_permission_unknown` warning means a role grants an `admin:`
   permission nothing checks. Warnings do not block publication. Verified by
   `gateway/src/rbac/policy_resources_tests.rs#issuers_no_provider_configures_are_reported_in_every_section`
   and
   `gateway/src/rbac/policy_resources_tests.rs#admin_permission_spellings_are_reported_only_when_nothing_checks_them`.
4. Run the stored suite in the **Test** view ([policy tests](policy-tests.md)).
   Under `POLICY_TESTS_REQUIRED=true` a failing or incomplete run blocks
   publication (ledger row V-PUB-04).
5. Simulate as each operator principal ([policy simulation](policy-simulation.md)):
   a case's `principal` states its issuer, organization, roles and scopes,
   and the simulator and test runner apply the candidate's mappings to them.
   Verified by
   `gateway/src/policy_simulation/tests.rs#a_case_organization_decides_an_inline_candidates_identity_mappings`
   and `gateway/src/policy_testing/tests.rs#a_case_organization_decides_identity_mappings_as_a_live_lane_does`.
6. Publish. In cluster mode the [gate above](#cluster-mode) applies.

This order is advice; the gateway enforces only the checks it names
(validation, the required suite and the cluster gate).

## Rolling back

Roll back the policy first, then the release. A build that predates v1
refuses to start, and a running one holds `security_revision_not_compiled`
on `/readyz`, while a v1 document is active
([rollback cutoff](deployment/postgres.md#the-rollback-cutoff);
[aborting a rollout](deployment/postgres.md#aborting-a-rollout)). Replacing
binaries first therefore takes the gateway down.

1. Make a 0.x document active, through a gateway of the current release:
   - by `POST /v1{ADMIN_PREFIX}/policy/rollback/{version}` to a 0.x revision.
     In cluster mode this asks nothing for the v1 format or for conditions
     and restores the revision exactly, at its original ETag; a 0.x revision
     that gives a role a `description` still needs every live member to
     advertise `policy_role_descriptions`, and is refused with `409`
     `capability_not_advertised` until it does, so prefer a revision without
     role descriptions while members of an older build are live. The rollback
     to a 0.x revision without role descriptions is tested in cluster mode by
     `gateway/src/admin_policy_app_tests.rs#cluster_policy_v1_documents_wait_for_every_live_member_to_read_them`
     and `gateway/src/storage/contract_tests.rs#policy_v1_documents_commit_read_and_serve_once_every_live_member_reads_them`
     (CI job `postgres-foundation-pg`). In standalone mode: **documented,
     not tested**;
   - or by a `PUT /v1{ADMIN_PREFIX}/policy` of the kept 0.x source document:
     **documented, not tested** over a live v1 policy.

   The same holds for each gated feature: a build without
   `policy_rule_conditions`, `policy_tool_argument_conditions`,
   `policy_element_metadata` or `policy_role_descriptions` needs a document
   without rule conditions, without a `tool_argument` leaf, without element
   metadata, or without role descriptions active
   before it starts, as the
   [rollback cutoff](deployment/postgres.md#the-rollback-cutoff) table says.
2. Then roll back the release. In cluster mode, history versions the older
   build cannot read stay unreadable to it.

Keep the 0.x source document for this (ADR-0004). A binary downgrade across
database migrations (migrations 37, 38 and 39 are coordinated upgrades) is
governed by [the PostgreSQL deployment guide](deployment/postgres.md#schema-migrations);
this guide neither promises nor tests one.

## What is not settled

- No end date or migration window is set for the 0.x format, or for the
  per-rule preview (`POST /v1{ADMIN_PREFIX}/policy/rules/preview`).
  Both remain supported on main. The owner sets the window; this guide does
  not.

## Documented, not tested

- A standalone rollback from a live v1 policy to a 0.x revision.
- A `PUT` of a 0.x document over a live v1 policy, in either mode.
- A cluster rollback to a 0.x revision that gives a role a `description`,
  which asks `policy.role_descriptions` (the code path is shared with every
  policy write; `gateway/src/admin_policy_app_tests.rs#cluster_policy_role_descriptions_wait_for_every_live_member`
  tests the gate, not through a rollback).
- That a release predating v1 refuses a v1 document, refuses to start, or
  holds `security_revision_not_compiled`: no such release is in this
  repository.
- A binary downgrade across database migrations.
