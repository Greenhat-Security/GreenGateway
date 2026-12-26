# Older cluster upgrades

The steps for each database change before schema 37. **You need this page only if your cluster runs a build older than schema 37**, which means one built before `v2.0.0-rc.1`. The two newest changes, [schema 37 to 38](postgres.md#coordinated-upgrade-schema-37-to-38) and [schema 38 to 39](postgres.md#coordinated-upgrade-schema-38-to-39), are in the PostgreSQL guide.

`gateway cluster-members` and `GET /v1{ADMIN_PREFIX}/cluster` show the schema you are on. `gateway migrate up` applies every missing change in order, so one stop is enough however far behind you are. Before you start, read each section from your schema upwards for its grant notes and settings.

### Coordinated upgrade: schema 36 to 37

Migration 37 (`rule_suggestion_bindings`, issue #243, checklist item 19)
moves both compatibility contracts from exactly schema 36 to exactly schema
37. It binds discovery rule suggestions to what they were generated against:
nine nullable columns on `greengateway.discovery_rule_suggestions` record a
generation run's generator and evidence schema versions, evidence cutoff,
evidence digest, policy ETag and semantic digest, and resource snapshot
(digest, completeness and components without the cluster security revision).
Nothing is backfilled: every existing suggestion, open ones included, reads
as unbound and is refused by `POST .../suggestions/{id}/accept` with
`409 suggestion_binding_unrecorded` until a generation run rebinds it; it
can still be opened in a draft or dismissed. Run
`POST /v1{ADMIN_PREFIX}/suggestions/generate` once the fleet is restored.
The constraints (a binding is all or nothing, and the digests, ETag and
versions have their shapes and bounds) are added `NOT VALID`, so the
migration never scans the table; they are enforced on every new row and
update. No table is added: the runtime role's existing grants on the table
cover the new columns, and no grant is needed. See
[Suggestion freshness](../reference/traffic-api.md#suggestion-freshness) for what the binding means.

The step is coordinated because no release approved migration 37's
checksum before a build applied it, so a schema-36 build has no window in
which it serves beside a schema-37 one. A schema-36 build left serving
would also write suggestions without bindings and accept them without the
freshness check. Back up the database and drain all schema-36 replicas and
workers. Run `gateway migrate up` as the migration role. Start one
schema-37 replica, check `/readyz`, then restore the fleet and traffic.

There is no schema downgrade. Once migration 37 commits, a schema-36 binary
refuses to start: recover forward with a schema-37 build. Do not restore
the pre-upgrade backup to make the old binary start: it omits every
revocation, policy change and login made after it, so using it is disaster recovery
under [the backup and recovery runbook](backup-and-recovery.md) and
[security-state rollback boundaries](rollback-boundary.md), and means
re-applying every later revocation.

### Coordinated upgrade: schema 35 to 36

Migration 36 (`caller_operation_bindings`, issue #425) moves both
compatibility contracts from exactly schema 35 to exactly schema 36. It
prepares caller operation IDs for every keyed admin change: it widens the
action list of `greengateway.authority_caller_operation_ids` to every action
a caller key will be reserved for, and adds one nullable column,
`binding_digest`: the SHA-256 of the one request a key belongs to. Every new
action must store one. The keyed service-token revoke and keyed approval
preparation keep their reservations, with no digest, and behave exactly as
before. Nothing is backfilled. The three constraints are added `NOT VALID`,
so the migration never scans the reservation table, which grows by one row
per keyed revocation and preparation; they are enforced on every new row. No table is added:
the runtime role's existing `SELECT, INSERT` on the table covers the new
column, and no grant is needed.

The step is coordinated because no release approved migration 36's
checksum before a build applied it, so a schema-35 build has no window in
which it serves beside a schema-36 one. It is not because a schema-35
writer would write a row migration 36 refuses: it reserves only keyed
revokes and preparations, which migration 36 still admits. Back up the
database and drain all schema-35 replicas and workers. Run
`gateway migrate up` as the migration role. Start one schema-36 replica,
check `/readyz`, then restore the fleet and traffic.

There is no schema downgrade. Once migration 36 commits, a schema-35 binary
refuses to start: recover forward with a schema-36 build. Do not restore
the pre-upgrade backup to make the old binary start: it omits every
revocation, policy change and login made after it, so using it is disaster recovery
under [the backup and recovery runbook](backup-and-recovery.md) and
[security-state rollback boundaries](rollback-boundary.md), and means
re-applying every later revocation.

### Coordinated upgrade: schema 34 to 35

Back up the database and drain all schema-34 replicas and workers. Run
`gateway migrate up` as the migration role. Migration 35 reserves existing
caller-supplied UUIDv7 service-token revoke IDs in
`greengateway.authority_caller_operation_ids`. An old writer running after
the backfill could accept a key already reserved by a different action.

The new `greengateway.mutation_approval_prepare_evidence` table keeps
preparation receipts through approval expiry and Connection deletion. Existing
approvals keep their original state and have no historical preparation receipt.
Where default privileges are disabled, grant the runtime role `SELECT, INSERT`
on both new tables. Start one schema-35 replica, check `/readyz`, then restore
the fleet and traffic. After migration, recover forward with a schema-35 build.

### Coordinated upgrade: schema 33 to 34

Migration 34 adds `greengateway.connection_mutation_approvals`. The table belongs
to the managed Connection store. Deleting a Connection deletes its approvals.
Drain all schema-33 replicas and run `gateway migrate up` as the migration role.
Where default privileges are disabled, grant the runtime role `SELECT, INSERT,
UPDATE, DELETE` on the new table. Start a schema-34 replica and verify readiness
before restoring traffic. After migration, recover forward with a schema-34 build.

**Restoring an authority with mutation approvals.** A snapshot taken before a
consumption or revocation can restore the occurrence to `approved`. Keep all
replicas drained and prevent new preparations. Verify the authority and
gateway clocks. Invalidate restored pending and approved occurrences before
serving, or wait the full 15-minute approval lifetime. The following read-only
check must return zero before dispatch resumes. A future timestamp requires
investigation before relying on elapsed time.

```sql
SELECT count(*) AS live_restored_approvals
FROM greengateway.connection_mutation_approvals
WHERE status IN ('pending', 'approved')
  AND expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint;
```

Verify the contract fence against the last known enrollment and use eligible
builds. Recover each upstream's approval replay records with its business
data before permitting egress. Upstream outcome reconciliation is necessary
for mutations whose response was lost across the restore.
[Approved mutation verification and retention](../connections/caller-assertions.md#preparing-and-reviewing-a-mutation)

### Coordinated upgrade: schema 32 to 33

Migration 33 adds actor metadata to the existing cluster admin-session evidence table.
Back up the database and drain all replicas, including maintenance workers. Run
`gateway migrate up` as the migration role, then start one schema-33 replica, verify
readiness and scale out. Existing table grants suffice. The migration preserves
previous evidence and enforces the new actor contract on subsequent writes. After
it commits, recover forward with a schema-33 build.

### Coordinated upgrade: schema 31 to 32

Migration 32 (`document_and_catalog_evidence_journal`, issue #425) makes `greengateway.document_change_evidence` and `greengateway.catalog_change_evidence` sources of the authority-event journal, and aligns the document evidence actor with migration 24's vocabulary. From this release every policy, tools and stored policy test suite commit (suggestion acceptance, the first-boot tools seed and the offline import's activations included) and every managed catalog publication journals its evidence row in its own transaction, after the evidence insert, taking one unit of `AUTHORITY_EVENT_JOURNAL_CAPACITY`, and the dispatcher delivers it ([Durable delivery](../authority-evidence.md#durable-delivery)). A full journal refuses the commit or the publication with `503` and commits nothing of it, and a first boot whose tools seed it refuses does not start. `actor_kind` admits `service_token`, and a new CHECK, `document_change_evidence_actor_metadata`, pairs every new row's kind with its auth mode exactly as migration 24's tables do; it is added `NOT VALID` and never validated, because a row committed before the migration keeps the vocabulary it was written in (a service-token caller as kind `principal` with auth mode `service_token`, and the issuer as the principal carried it). Writers now record a service token as kind `service_token` and a principal's canonical issuer; the dispatcher reads the old rows the same way. The migration journals the document and catalog evidence already committed, after every event already in the journal, both tables together in their own commit order and each at its own commit time, and leaves the capacity as it was: a deployment whose units in use now exceed it refuses every journaled change except an admin session withdrawal until retention frees room, so compare `greengateway_authority_event_journal_retained` plus the evidence row counts with the capacity before migrating. It moves both compatibility contracts from exactly schema 31 to exactly schema 32. Once the ledger reaches 32 a schema-31 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-32 binary refuses to start against a schema-31 ledger until `gateway migrate up` has run. A schema-31 binary must not keep serving after the migration in any case: it would commit policy, tools and catalog changes whose evidence is never journaled, so they would never be delivered, and its document rows for a service-token caller would break the new CHECK. No moment exists in which both binaries serve, so this release cannot roll replica by replica, and that includes a fleet on migration 25's prepared release:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the old fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration from schema 31. From schema 30 it applies migrations 31 and 32 in order, from the schema-28 release migrations 29 through 32, and from the prepared release's schema 24 migrations 25 through 32, recording migration 25 under its approved checksum; from an older database it applies each missing one in order, so follow [the schema 30 to 31 upgrade](#coordinated-upgrade-schema-30-to-31) and the steps before it as well, including their grant and delivery notes. Then `gateway migrate check` must exit `0`. The migration adds no table, so it needs no new grant.
4. **Start the schema-32 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. A replica with `AUTHORITY_EVENT_SINK` set delivers the backfilled rows first, in journal order.

There is no way back to a schema-31 binary against the migrated database; recover forward with a schema-32 build. The backfill reads both evidence tables once, and replacing the journal's source CHECK and the document table's kind CHECK reads `authority_event_journal` and `document_change_evidence` under their `ALTER TABLE` locks; all of it grows with the number of policy, tools and catalog changes and runs while nothing serves. The new pairing CHECK reads nothing, because it is not validated.

### Coordinated upgrade: schema 30 to 31

Migration 31 (`policy_analysis_suppressions`, issue #243) adds one table, `greengateway.policy_analysis_suppressions`, which holds the [suppressions of policy analyzer findings](../policy-analysis.md#suppressions) every replica reads when it answers `POST /v1{ADMIN_PREFIX}/policy/analyses`, and moves both compatibility contracts from exactly schema 30 to exactly schema 31. A suppression is review state, not authority: it changes no authorization decision, advances no security revision and writes no outbox row. Once the ledger reaches 31 a schema-30 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-31 binary refuses to start against a schema-30 ledger until `gateway migrate up` has run. A schema-30 binary must not keep serving after the migration in any case: it would analyze without the suppressions the other replicas read, so one finding would read as suppressed through one replica and as open through another. No moment exists in which both binaries serve, so the schema-31 release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the old fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration from schema 30. Migrations 29, 30 and 31 reached `main` in one change, so from the schema-28 release it applies all three in order; from an older database it applies each missing one in order, so follow [the schema 29 to 30 upgrade](#coordinated-upgrade-schema-29-to-30) and the steps before it as well, including their grant notes. Then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now. Nothing reads the new table at startup, so a missing grant does not stop a replica from becoming ready; it makes every suppression request answer `503` with reason `policy_analysis_suppressions_unavailable`, and every analysis report its suppressions as unavailable, hiding nothing.
4. **Start the schema-31 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out.

There is no way back to a schema-30 binary against the migrated database; recover forward with a schema-31 build. The migration creates an empty table and reads nothing.

### Coordinated upgrade: schema 29 to 30

Migration 30 (`policy_replay_jobs`, issue #243) adds one table, `greengateway.policy_replay_jobs`, and one sequence, `greengateway.policy_replay_job_fence`, which hold cluster-mode [historical policy replay jobs](../policy-replay.md#cluster-jobs), and moves both compatibility contracts from exactly schema 29 to exactly schema 30. From the schema-30 release the replay routes serve in cluster mode instead of answering `503 policy_replay_unsupported_in_cluster`: a job is a row every replica serves, run by whichever replica's worker claims it under a fenced lease, and checkpointed after every page so a takeover resumes it exactly once. Once the ledger reaches 30 a schema-29 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-30 binary refuses to start against a schema-29 ledger until `gateway migrate up` has run. A schema-29 replica left serving would still answer every replay route `503` while the new fleet admits jobs into the shared table, so one deployment would give two answers for one job. No moment exists in which both binaries serve, so the schema-30 release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-29 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration from schema 29 (from an older database it applies each missing one in order, so follow [the schema 28 to 29 upgrade](#coordinated-upgrade-schema-28-to-29) and the steps before it as well, including their grant and delivery notes), then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run both the `ON ALL TABLES` and the `ON ALL SEQUENCES` grants now: the workers draw lease fences from the new sequence. Nothing reads the new table at startup, so a missing grant does not stop a replica from becoming ready; it makes every replay route answer `503 policy_replay_store_unavailable` and leaves the workers logging their failed claims.
4. **Start the schema-30 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. Every replica runs one replay worker from start to drain.

There is no way back to a schema-29 binary against the migrated database; recover forward with a schema-30 build. The table starts empty and backfills nothing, so the migration itself is fast. Replay jobs are analysis state, not security state: losing the table's contents in a disaster recovery loses unfinished and retained jobs, never authority, and standalone jobs, which live in their replica's memory, are never imported. The seeded contract fence is unchanged, and every schema-30 build meets it.

### Coordinated upgrade: schema 28 to 29

Migration 29 (`policy_test_suites`, issue #243) adds two tables, `greengateway.policy_test_suite_versions` and `greengateway.policy_test_suite_active`, which hold the [stored policy test suite](postgres.md#the-policy-control-plane), and widens three CHECKs of `greengateway.document_change_evidence` so that a suite commit's evidence row (action `policy_tests.publish`, resource type `policy_tests`) is accepted. Every evidence row already committed is still accepted, and `configuration.import` stays limited to the policy and tools documents. The migration writes no row: a cluster starts with no stored suite. It moves both compatibility contracts from exactly schema 28 to exactly schema 29. Once the ledger reaches 29 a schema-28 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-29 binary refuses to start against a schema-28 ledger until `gateway migrate up` has run. A schema-28 binary must not keep serving after the migration in any case: it serves no suite route and runs no stored suite, so replicas behind one load balancer would answer the same request differently. No moment exists in which both binaries serve, so the schema-29 release cannot roll replica by replica, and that includes a fleet on migration 25's prepared release:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the old fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration from schema 28. From schema 27 the schema-29 release applies migrations 28 and 29 in order, from schema 26 migrations 27 through 29, and from the prepared release's schema 24 migrations 25 through 29, recording migration 25 under its approved checksum; from an older database it applies each missing one in order, so follow [the schema 27 to 28 upgrade](#coordinated-upgrade-schema-27-to-28) and the steps before it as well, including their grant and delivery notes. Then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now: the two new tables need it. Nothing reads them at startup, so a missing grant does not stop a replica from becoming ready; it makes every suite request, and every test run or evidence package that names the stored suite, answer `503` with reason `policy_tests_unavailable` instead.
4. **Start the schema-29 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out.

There is no way back to a schema-28 binary against the migrated database; recover forward with a schema-29 build. Replacing the evidence CHECKs reads `document_change_evidence` once under its `ALTER TABLE` lock, which grows with the number of policy and tools commits and runs while nothing serves.

### Coordinated upgrade: schema 27 to 28

Migration 28 (`connection_create_replace_evidence`, issue #425) lets `greengateway.connection_change_evidence` record a Connection create, a replace and a credential binding change. Its action CHECK admits `connection.create`, `connection.replace` and `credential.binding_change` beside `connection.delete`; a new closed column, `revision_axis` (`connection` or `credential`), names the revision chain a row's versions count; a new nullable `new_version` records the revision after the change; `prior_version` becomes nullable; and one table CHECK names each action's axis and transition: a create records no prior version and new version 1, a replace a prior specification version of at least 1 and a strictly greater new one, a binding change a prior credential revision of at least 0 (a Connection created without credential authority is at 0) and a strictly greater new one, and a delete, as before, a prior version of at least 1 and no new one. Every existing row is a delete and is given the `connection` axis, which its prior version always counted; the column's default exists only for the migration. From this release every committed Connection create and replace writes its row in the change's transaction, after the outbox row and carrying its shared revision, and journals it; a replace that advances the credential revision also writes and journals a `credential.binding_change` row under the same operation ID and shared revision. The rows hold the actor, identifiers and revisions only, never the specification, a binding, a bound secret ID or a locator. The dispatcher delivers them on the `connection` and `credential` axes. A full journal refuses the create or replace with `503`, a change whose evidence cannot be written commits nothing, and an identical replace records nothing ([The Connection control plane](postgres.md#the-connection-control-plane)). Nothing is backfilled: a Connection created or replaced before the migration has no row for that create or replace, and its cascading `connection_documents` history stays the only record of who wrote it. The migration moves both compatibility contracts from exactly schema 27 to exactly schema 28. Once the ledger reaches 28 a schema-27 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-28 binary refuses to start against a schema-27 ledger until `gateway migrate up` has run. A schema-27 binary must not keep serving after the migration in any case: it would create and replace Connections, and change their credential authority, without evidence or a journaled event, so a Connection created during the overlap would start its evidence at a later change. No moment exists in which both binaries serve, so this release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the old fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration from schema 27. From the prepared release's schema 24 the schema-28 release applies migrations 25 through 28 in order, recording migration 25 under its approved checksum; from an older database it applies each missing one in order, so follow [the schema 26 to 27 upgrade](#coordinated-upgrade-schema-26-to-27) and the steps before it as well, including their grant and delivery notes. Then `gateway migrate check` must exit `0`. Migration 28 itself needs no grant step: it adds columns to and changes the constraints of a table the runtime role can already insert into, and table privileges cover the new columns.
4. **Start the schema-28 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. Each Connection create and replace from now on adds one event to the authority-event journal, and a replace that changes credential authority adds two, so Connection changes now count against `AUTHORITY_EVENT_JOURNAL_CAPACITY` like a delete.

There is no way back to a schema-27 binary against the migrated database; recover forward with a schema-28 build. Validating the new CHECKs reads the Connection evidence table once under its `ALTER TABLE` lock; it grows with the history and runs while nothing serves.

### Coordinated upgrade: schema 26 to 27

Migration 27 (`service_token_issue_evidence`, issue #425) lets `greengateway.service_token_change_evidence` record a service-token issue. Its action CHECK admits `service_token.issue` beside `service_token.rotate` and `service_token.revoke`, `prior_version` becomes nullable, and one table CHECK names each action's revisions: an issue records no prior version and new version 1, the token row's first revision; a rotate or a revoke records a prior version of at least 1 and a strictly greater new one, as before. From the schema-27 release every committed token create writes one issue row in the create's transaction, after the token row and its outbox row and carrying the outbox row's shared revision, and journals it; the dispatcher delivers it as `service_token.issue` on the token axis. A full journal refuses the create with `503`, and a create whose evidence cannot be written mints no token ([Service tokens](postgres.md#service-tokens)). Nothing is backfilled: a token issued before the migration has no issue row, and its `created_by` stays the only record of who issued it. The migration moves both compatibility contracts from exactly schema 26 to exactly schema 27. Once the ledger reaches 27 a schema-26 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-27 binary refuses to start against a schema-26 ledger until `gateway migrate up` has run. A schema-26 binary must not keep serving after the migration in any case: it would issue tokens without their evidence, so a token issued during the overlap would start its evidence at a rotate or a revoke. No moment exists in which both binaries serve, so the schema-27 release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the old fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration from schema 26. From the prepared release's schema 24 the schema-27 release applies migrations 25 through 27 in order, recording migration 25 under its approved checksum; from an older database it applies each missing one in order, so follow [the schema 25 to 26 upgrade](#coordinated-upgrade-schema-25-to-26) and the steps before it as well, including their grant and delivery notes. Then `gateway migrate check` must exit `0`. Migration 27 itself needs no grant step: it changes the constraints of a table the runtime role can already insert into.
4. **Start the schema-27 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. Each token issued from now on adds one event to the authority-event journal, so token creation now counts against `AUTHORITY_EVENT_JOURNAL_CAPACITY` like a rotate or a revoke.

There is no way back to a schema-26 binary against the migrated database; recover forward with a schema-27 build or a later one. Validating the new CHECK reads the token evidence table once under its `ALTER TABLE` lock; it grows with the history and runs while nothing serves.

### Coordinated upgrade: schema 25 to 26

Migration 26 (`admin_session_evidence_journal`, issue #425) makes `greengateway.admin_session_evidence` a source of the authority-event journal and adds `reserved_withdrawals` to `greengateway.authority_event_state`. From the schema-26 release every cluster admin session grant and withdrawal journals its evidence row in the statement that writes it, and the dispatcher delivers it. A grant takes two units of `AUTHORITY_EVENT_JOURNAL_CAPACITY`, its own event's and one held for its withdrawal, and is refused with `503` when both do not fit; a withdrawal (logout, replacement, a provider rejection, expiry) spends its held unit and is never refused for capacity ([Admin session withdrawals and journal capacity](../authority-evidence.md#admin-session-withdrawals-and-journal-capacity)). The migration journals the admin session evidence already committed, after every event already in the journal and in its own commit order, holds one unit for every `admin_sessions` row it finds, and leaves the capacity as it was. It moves both compatibility contracts from exactly schema 25 to exactly schema 26. Once the ledger reaches 26 a schema-25 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-26 binary refuses to start against a schema-25 ledger until `gateway migrate up` has run. A schema-25 binary must not keep serving after the migration in any case: it would grant and withdraw sessions without journaling their evidence, and its other journaled changes could spend the units sessions hold, so a logout could again be refused at capacity. No moment exists in which both binaries serve, so the schema-26 release cannot roll replica by replica, and that includes a fleet on migration 25's prepared release, which serves schemas 24 and 25 but not 26:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the old fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration from schema 25. From the prepared release's schema 24 it applies migrations 25 and 26 in order, recording migration 25 under its approved checksum; from an older database it applies each missing one in order, so follow [the schema 23 to 24 upgrade](#coordinated-upgrade-schema-23-to-24) and the steps before it as well, including their grant and delivery notes. Then `gateway migrate check` must exit `0`. Migration 26 itself needs no grant step: it adds a column to a table the runtime role can already update and a source to a table it can already insert into, and table privileges cover both.
4. **Start the schema-26 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. `greengateway_authority_event_journal_reserved` starts at the number of session rows the migration found, and `greengateway_authority_event_journal_retained` now counts those held units with the retained events.

There is no way back to a schema-25 binary against the migrated database; recover forward with a schema-26 build. Replacing the journal's `source` CHECK reads the journal once under its `ALTER TABLE` lock, and journaling the existing session evidence is one statement over that table; both grow with the history and run while nothing serves.

### Rolling upgrade: schema 24 to 25

This release does not take part in this step. Its manifest ends at 39 and it serves only schema 39 ([schema 38 to 39](postgres.md#coordinated-upgrade-schema-38-to-39)); it carries migration 25 byte for byte, so its migrator records the approved checksum, but no prepared replica can serve beside it. The step rolls between the prepared release and its successor, the schema-25 release: the release gate pins it as `48eb653`, and every later `main` build before migration 26 also ends at 25. From a fleet on the prepared release, either roll to the schema-25 release as below and then take the coordinated step to this release, or take the coordinated upgrade straight to this release, whose `gateway migrate up` applies migrations 25 through 38 in order.

Migration 25 (`catalog_change_evidence_actor_metadata`, issues #425 and #426) is the first migration that was approved before any build applied it, and the schema-25 release applies it. It adds three nullable columns, `actor_kind`, `actor_auth_mode` and `actor_issuer`, to `greengateway.catalog_change_evidence`, under the CHECK migration 24 put on the three journaled evidence tables: a row records all three or none, in a pairing authentication can produce, and an issuer only for a principal. It backfills nothing. The schema-25 release and its prepared release wrote none of the columns: their catalog publications recorded the publishing subject alone, so those rows record none of the three, which the CHECK admits. A later release records the whole actor, subject, kind, auth mode and canonical issuer, on every catalog publication; the rows committed before it keep saying "not recorded". Its SQL is `gateway/src/storage/migrations/0025_catalog_change_evidence_actor_metadata.sql`, SHA-256 `7d7458311798be0ee0346fff70581300a4d29984ba90d51cd3bccbd00a9ee84f`, byte for byte the file the prepared release approved.

Two builds take part:

- **The prepared release**, the release before the schema-25 release (`lane/426b/prepare-first-extension`, commit `28174a3`, on `main` since merge train #659). The release gate pins it as `ffa61ed`, `main` immediately before the schema-25 release merged, which carries it. Its manifest ends at 24, and its read and write contracts cover schema 24 and, as an approved extension recognized by that exact version and checksum, schema 25. It serves a database that holds migration 25 (startup, readiness and the fence raise accept it, and `GET /v1{ADMIN_PREFIX}/cluster` reports `schema.current_version` 25 as compatible), but its `gateway migrate up`, `gateway migrate check` and standalone-to-cluster import refuse such a database ("the schema ledger contains a migration this gateway build does not carry") and change nothing: it never applies or manages migration 25.
- **The schema-25 release**, its successor (`lane/426b/apply-first-extension`, which the release gate pins as `48eb653`, merge train #668's merge of it onto `main`). Its manifest ends at 25 and it serves exactly schema 25. Against the prepared release's schema 24 it refuses to start, naming the one unapplied migration, and its readiness reports `schema_incompatible`; its `gateway migrate check` reports `1 migration(s) unapplied after 24 applied`, and its `gateway migrate up` applies migration 25 and nothing else, recording exactly the approved checksum.

Because both builds serve schema 25, and both write `catalog_change_evidence` with the same explicit column list, they can share the expanded database. The step therefore rolls, in this order:

1. **Every replica runs the prepared release.** `gateway cluster-members` must show no other build live: a schema-24 build without the approval answers `schema_incompatible` the moment migration 25 commits, and so does any build that predates schema 24. If one is live, replace it with the prepared release first, or take [the coordinated upgrade](postgres.md#coordinated-upgrade-on-kubernetes) instead.
2. **Back up** ([backup and recovery](backup-and-recovery.md)).
3. **Expand:** run the schema-25 release's `gateway migrate up` as the migration role, from a migration Job, while the prepared replicas keep serving, then its `gateway migrate check`, which must exit `0`. Every prepared replica stays ready, and `GET /v1{ADMIN_PREFIX}/cluster` on each reports `schema.current_version` 25 as compatible.
4. **Roll:** replace the replicas with the schema-25 release one at a time behind the readiness-gated load balancer ([rolling update on Kubernetes](postgres.md#rolling-update-on-kubernetes)). A replica of the schema-25 release started before step 3 refuses to start, so a rollout that runs ahead of the migration stalls with the prepared replicas still serving.
5. **Finish** when `gateway cluster-members` shows only the schema-25 release live.

Rolling back to the prepared release is a binary replacement at any point: it serves the expanded schema, so put its image back and leave the database alone. Rolling back further, to a build without the approval, stops being possible once step 3 commits, because that build refuses the expanded ledger; restoring a backup taken before it is a disaster-recovery decision, not a rollback ([the rollback cutoff](postgres.md#the-rollback-cutoff)). The step registers no gated operation, so nothing is refused while prepared replicas are live. It needs no new grant: it adds columns to an existing table, and the runtime role's table privileges ([roles and grants](roles-and-grants.md)) cover them.

The migration takes an `ACCESS EXCLUSIVE` lock on `catalog_change_evidence` and reads the table once to validate its CHECK. Nothing on the request path touches that table. A catalog publication that arrives meanwhile waits for the lock while it holds the lock that serializes Connection mutations, so Connection control-plane writes pause until the migration commits; its own lock wait is bounded by `DATABASE_MIGRATION_STATEMENT_TIMEOUT_MS`.

**What proves it, and what does not.** In-crate at the schema-25 release, against a real database: `storage::migrations`' `migration_twenty_five_is_the_extension_its_prepared_release_approved` pins the schema-25 release's migration 25 to the approved checksum, `this_build_applies_the_approved_extension_before_it_serves` proves the schema-25 release's refusal of schema 24, its migrator applying exactly the approved migration and its serving after, and `migration_twenty_five_adds_catalog_actor_metadata_and_guesses_none` the migration itself; the connection store's `catalog_evidence_on_the_expanded_schema_records_no_actor_metadata_yet` proves the catalog writer both builds share on the expanded table. Later builds replace that test with `catalog_evidence_records_the_whole_actor_for_every_catalog_action`, because their writer fills the three columns. The prepared release's own tests prove its side against a database expanded by the same bytes. The release gate runs the two builds side by side. `rolling_upgrade.rs`'s `a_prepared_release_and_its_successor_serve_one_deployment`, with the pinned prepared build `ffa61ed` and successor `48eb653`, starts both replicas on the prepared release and takes the expand phase: the successor's `migrate up` applies exactly migration 25 under the approved checksum while both stay ready and serve proxied traffic, and the prepared release's `migrate check` refuses to manage the expanded ledger while the successor's calls it current. With one replica replaced by the successor it runs one `If-Match` chain across both builds, revocations through either binding both, the rollback to the prepared release on the expanded schema with the authority not rewound, the roll forward, and an unapproved next migration stalling both. `scripts/upgrade_pair_evidence.py` then checks what the row observed against the pair the matrix publishes as this step's `qualified_pair`. That qualifies the two pinned commits as debug builds with the admin UI stubbed, not the shipped images, and not traffic continuity during a replacement; a later build on either side is qualified only once a re-pin names it. No pair row writes `catalog_change_evidence`, so the writer both builds share on the expanded table rests on the in-crate tests above, and the step has no backfill, activation or contraction to prove: contraction stays open ([requirement 4](../architecture/ha-state-model.md#requirements-before-declaring-an-adjacent-release-pair-supported)). The coordinated upgrade still works for this step as for every other: drain, run the schema-25 release's `gateway migrate up`, start the schema-25 release.

### Coordinated upgrade: schema 23 to 24

Migration 24 (`authority_evidence_actor_metadata`, issue #425) adds three nullable columns, `actor_kind`, `actor_auth_mode` and `actor_issuer`, to each of `greengateway.connection_change_evidence`, `greengateway.service_token_change_evidence` and `greengateway.jwt_revocation_evidence`, with a CHECK on each table that a row records all three or none, in a pairing authentication can produce, and an issuer only for a principal. It backfills nothing: a row committed before the migration keeps all three `NULL`, and is delivered with `null` there rather than a guess. Migration 23's `greengateway.document_change_evidence` and `greengateway.catalog_change_evidence` are not changed: the first already records an actor kind, auth mode and issuer in its own columns, and the second still records the subject alone ([Actor metadata](../authority-evidence.md#actor-metadata)). It moves both compatibility contracts from exactly schema 23 to exactly schema 24. Once the ledger reaches 24 a schema-23 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-24 binary refuses to start against a schema-23 ledger until `gateway migrate up` has run. A schema-23 binary must not keep serving after the migration in any case: the Connection, service-token and JWT revocation evidence it writes would record no actor kind, auth mode or issuer. No moment exists in which both binaries serve, so this release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-23 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration (from an older database it applies each missing one in order; follow [the schema 22 to 23 upgrade](#coordinated-upgrade-schema-22-to-23) and the steps before it as well, including their grant and delivery notes), then `gateway migrate check` must exit `0`. Migration 24 itself needs no grant step: it adds columns to tables the runtime role can already write, and table privileges cover new columns.
4. **Start the schema-24 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. Every Connection delete, service-token rotate or revoke and effective JWT revoke now records who acted by subject, kind (`principal`, `service_token` or `system`), auth mode and, for a principal that has one, canonical issuer, and the dispatcher delivers the kind, the auth mode and a keyed issuer reference ([Durable delivery](../authority-evidence.md#durable-delivery)).

There is no way back to a schema-23 binary against the migrated database; recover forward with a schema-24 build. The columns are added without a default, so existing rows are not rewritten; validating each new CHECK reads the evidence table once under its `ALTER TABLE` lock, which is brief while the evidence history is short.

### Coordinated upgrade: schema 22 to 23

Migration 23 (`document_and_catalog_change_evidence`, issue #425) adds two tables, `greengateway.document_change_evidence` and `greengateway.catalog_change_evidence`, and moves both compatibility contracts from exactly schema 22 to exactly schema 23. From this release every committed policy change (the policy API's mutations and a discovery suggestion's acceptance), every tools document commit (an OpenAPI tools registration, the first-boot seed, the offline import) and every managed MCP or OpenAPI catalog publication (a refresh, a registration, an overlay put or delete) writes one evidence row in its own transaction, and a change whose evidence cannot be written is not committed. Once the ledger reaches 23 a schema-22 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-23 binary refuses to start against a schema-22 ledger until `gateway migrate up` has run. No moment exists in which both binaries serve, so this release cannot roll replica by replica; a schema-22 replica left serving would also commit policy, tools and catalog changes that leave no evidence. The new tables are not in the authority-event journal yet (its `source` list is migration 21's), so the dispatcher does not deliver their rows; read them with SQL until a later release journals them.

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-22 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration (from an older database it applies each missing one in order; follow [the schema 21 to 22 upgrade](#coordinated-upgrade-schema-21-to-22) and [the schema 20 to 21 upgrade](#coordinated-upgrade-schema-20-to-21) as well, including the latter's delivery settings), then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now. **This matters at first boot.** A cluster that has never seeded its tools document seeds it at startup, and that seed now writes an evidence row: without the grant the seed fails and the replica refuses to start, naming the table. On a deployment that is already seeded, nothing reads the new tables at startup, so a missing grant instead makes every policy mutation, suggestion acceptance, OpenAPI tools registration and catalog publication fail closed (`503` for policy and tools, a store error for catalogs) with nothing written.
4. **Start the schema-23 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out.

There is no way back to a schema-22 binary against the migrated database; recover forward with a schema-23 build. The tables start empty and backfill nothing: a policy or tools version, or a catalog, committed before this release has no evidence row, and its version row (or, for a catalog, its current row) remains its only actor record. The migration creates two tables and one index, so it is fast and rewrites no data.

### Coordinated upgrade: schema 21 to 22

Migration 22 (`policy_drafts`, issue #243) adds one table, `greengateway.policy_drafts`, which holds [server-side policy drafts](postgres.md#the-policy-control-plane), and moves both compatibility contracts from exactly schema 21 to exactly schema 22. Once the ledger reaches 22 a schema-21 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-22 binary refuses to start against a schema-21 ledger until `gateway migrate up` has run. No moment exists in which both binaries serve, so this release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-21 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration (from a schema-20 database it applies 21 and then 22; follow [the schema 20 to 21 upgrade](#coordinated-upgrade-schema-20-to-21) as well, including its grant step and its authority-event sink settings), then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now. Nothing reads the new table at startup, so a missing grant does not stop a replica from becoming ready; it makes every policy draft request answer `503` with reason `policy_drafts_unavailable` instead.
4. **Start the schema-22 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out.

There is no way back to a schema-21 binary against the migrated database; recover forward with a schema-22 build. The table starts empty and backfills nothing, so the migration itself is fast. Drafts are not security state: losing the table's contents in a disaster recovery loses unpublished work, never authority. The seeded contract fence is unchanged, and every schema-22 build meets it.

### Coordinated upgrade: schema 20 to 21

Migration 21 (`authority_event_journal`, issue #425) adds three tables, `greengateway.authority_event_state`, `greengateway.authority_event_journal` and `greengateway.authority_event_cursors`, journals every existing Connection-deletion, service-token rotate/revoke and JWT-revocation evidence row in commit order, and moves both compatibility contracts from exactly schema 20 to exactly schema 21. Once the ledger reaches 21 a schema-20 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-21 binary refuses to start against a schema-20 ledger until `gateway migrate up` has run. A schema-20 binary must not keep serving after the migration in any case: the evidence it writes would never be journaled. No moment exists in which both binaries serve, so this release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-20 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration (from a schema-19 database it applies 20 and then 21; follow [the schema 19 to 20 upgrade](#coordinated-upgrade-schema-19-to-20) as well, including its grant step), then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now. Every schema-21 replica writes the journal's capacity at startup, so a missing grant refuses startup rather than failing later.
4. **Start the schema-21 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. Every Connection delete, service-token rotate or revoke and effective JWT revoke now reserves journal capacity in its own transaction (`AUTHORITY_EVENT_JOURNAL_CAPACITY`, default 1,000,000 retained events). To deliver the journal, set `AUTHORITY_EVENT_SINK` (`log` or `file`) and `AUTHORITY_PSEUDONYM_KEY_ALIAS` on every replica in the same rollout: both are part of the static-configuration fingerprint, and a replica whose key alias does not resolve refuses to start. See [Durable delivery](../authority-evidence.md#durable-delivery).

There is no way back to a schema-20 binary against the migrated database; recover forward with a schema-21 build. The backfill writes one small journal row per existing evidence row, so the migration is as fast as the evidence history is short. Until a dispatcher first runs, journal rows older than `AUTHORITY_EVENT_RETENTION_HOURS` are pruned by age under `AUTHORITY_EVIDENCE_DURABILITY=best_effort` (under `required` nothing is pruned before a cursor exists), so a best-effort deployment that turns delivery on more than a retention window after upgrading delivers only the recent history; the evidence rows themselves are never pruned.

### Coordinated upgrade: schema 19 to 20

Migration 20 (`contract_fence`, issue #426) adds two tables and moves both compatibility contracts from exactly schema 19 to exactly schema 20. `greengateway.contract_fence` is one row, seeded open (generation 0, no minimum schema, no capability), with a trigger that only lets it move forward; `greengateway.schema_backfills` starts empty. Once the ledger reaches 20 a schema-19 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-20 binary refuses to start against a schema-19 ledger until `gateway migrate up` has run. No moment exists in which both binaries serve, so this release cannot roll replica by replica. That includes both builds of [the qualified pair at schema 18](../architecture/ha-state-model.md#the-qualified-pair-at-schema-18-issue-426-pr-2): the pair proves those two builds against one schema-18 database, not a step from either of them to this release.

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-19 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration (from a schema-18 database it applies 19 and then 20; follow [the schema 18 to 19 upgrade](#coordinated-upgrade-schema-18-to-19) as well), then `gateway migrate check` must exit `0`. **The grants matter this time.** Unlike migrations 16, 18 and 19, the new fence table is read at startup and by every heartbeat. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now: a replica that cannot read `greengateway.contract_fence` refuses to start, and its error names the table. It does not fall back to serving without the fence.
4. **Start the schema-20 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out.

There is no way back to a schema-19 binary against the migrated database; recover forward with a schema-20 build. Every schema-20 build meets the seeded fence, and nothing in that release raises it. The migration creates two small tables and seeds one row, so it is fast and rewrites no data. Because no build older than this one accepts a schema-20 ledger, every build that can ever serve the database is one that checks the fence.

### Coordinated upgrade: schema 18 to 19

Migration 19 (`admin_sessions`, issue #424) adds three tables, `greengateway.admin_session_logins`, `greengateway.admin_sessions` and `greengateway.admin_session_evidence`, and moves both compatibility contracts from exactly schema 18 to exactly schema 19. Once the ledger reaches 19 a schema-18 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-19 binary refuses to start against a schema-18 ledger until `gateway migrate up` has run. No moment exists in which both binaries serve, so this release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-18 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration, then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now. Nothing reads the new tables at startup, so a missing grant does not stop a replica from becoming ready; with `ADMIN_SESSION_MODE=cluster_postgres` it makes every cookie sign-in and session request fail closed with `503` instead, and the maintenance singleton records `admin_session_prune` as failing.
4. **Start the schema-19 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. To turn shared sessions on, set `ADMIN_SESSION_MODE=cluster_postgres` on every replica in the same rollout: the session settings are part of the static-configuration fingerprint.

There is no way back to a schema-18 binary against the migrated database; recover forward with a schema-19 build. The tables start empty and backfill nothing, because cluster mode refused admin sessions before this release; the migration itself is fast.

### Coordinated upgrade: schema 17 to 18

Migration 18 (`service_token_and_jwt_evidence`, issue #425) adds two tables, `greengateway.service_token_change_evidence` and `greengateway.jwt_revocation_evidence`, and moves both compatibility contracts from exactly schema 17 to exactly schema 18. Once the ledger reaches 18 a schema-17 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-18 binary refuses to start against a schema-17 ledger until `gateway migrate up` has run. No moment exists in which both binaries serve, so this release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-17 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration, then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now. Nothing reads the new tables at startup, so a missing grant does not stop a replica from becoming ready; it makes every service-token rotate and revoke, and every `gateway revoke-jwt`, fail closed with a store error instead.
4. **Start the schema-18 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out.

There is no way back to a schema-17 binary against the migrated database; recover forward with a schema-18 build. The tables only ever gain rows from committed token rotations and revocations and from JWT revokes, so the migration itself is fast and backfills nothing: a token or a revocation that predates it has no evidence row.

### Coordinated upgrade: schema 16 to 17

Migration 17 (`cluster_member_capabilities`, issue #426) adds one column to the membership roster, `greengateway.cluster_members.capabilities`, and moves both compatibility contracts from exactly schema 16 to exactly schema 17. Once the ledger reaches 17 a schema-16 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-17 binary refuses to start against a schema-16 ledger until `gateway migrate up` has run. No moment exists in which both binaries serve, so this release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-16 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration, then `gateway migrate check` must exit `0`. The new column sits on an existing table, so the runtime role's existing grants cover it and no grant needs re-applying.
4. **Start the schema-17 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out. `gateway cluster-members` now lists each member's recognized `capabilities`; every schema-17 replica advertises `operation_requirements`.

A schema-16 replica that is still heartbeating when the migration lands keeps refreshing its row and advertises nothing, because the column's default is the empty list and nothing is backfilled. Its row ages out on its own once it stops. There is no way back to a schema-16 binary against the migrated database; recover forward with a schema-17 build. The migration adds one bounded column with a constant default, so it is fast and rewrites no data.

### Coordinated upgrade: schema 15 to 16

Migration 16 (`connection_change_evidence`, issue #425) moves both compatibility contracts from exactly schema 15 to exactly schema 16. Once the ledger reaches 16 a schema-15 replica answers `/readyz` with `schema_incompatible` (and, restarted, refuses to start), while a schema-16 binary refuses to start against a schema-15 ledger until `gateway migrate up` has run. No moment exists in which both binaries serve, so this release cannot roll replica by replica:

1. **Back up** the database ([backup and recovery](backup-and-recovery.md)). This is disaster-recovery insurance, not a rollback path.
2. **Drain the schema-15 fleet.** Remove every old replica from the load balancer, let its in-flight requests finish, then stop it (`Recreate`, or scale the old set to zero). Do this before migrating: a `schema_incompatible` replica keeps answering requests still routed to it. The deployment serves nothing from here until step 4.
3. **Migrate** with the new binary, as the migration role: `gateway migrate up` applies one migration, then `gateway migrate check` must exit `0`. If the runtime role's default privileges are not set ([roles and grants](roles-and-grants.md)), re-run the `ON ALL TABLES` grant now. Nothing reads the new table at startup, so a missing grant does not stop a replica from becoming ready; it makes every Connection delete fail closed with a store error instead.
4. **Start the schema-16 fleet**: one replica first, confirm `/readyz` answers `200`, then scale out.

There is no way back to a schema-15 binary against the migrated database; recover forward with a schema-16 build. The table only ever gains rows from committed Connection deletes, so the migration itself is fast and backfills nothing.
