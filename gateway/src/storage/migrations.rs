//! Versioned, checksummed PostgreSQL migrations (issue #241, PR 4).
//!
//! This module owns the schema's whole lifecycle discipline: one checked-in,
//! ordered, checksummed set of migrations; a ledger table that records what
//! was applied and by which checksum; an advisory lock that serializes
//! concurrent migrators; a `migrate check` / `migrate up` CLI; and the
//! startup validation an application pod performs (validate only -- a pod
//! never migrates unless development auto-migration is explicitly enabled).
//!
//! ## The rules, and why
//!
//! - **Migrations are append-only and transactional.** Each runs inside one
//!   transaction together with its ledger row: a migration that fails rolls
//!   back completely, so the ledger is never mid-flight and a "dirty"
//!   database cannot exist. Destructive changes are a later, explicit
//!   finalization step, never smuggled into a migration. Additive SQL alone
//!   does not establish rolling compatibility: issue #426 requires an
//!   explicitly prepared and qualified adjacent release pair.
//! - **A migration that removes anything says so** ([`Contraction`], issue
//!   #426): before its SQL runs, the same transaction raises the durable
//!   contract fence past every build that still needs what it removes and
//!   refuses while any such build is live (`storage::contraction`).
//! - **The ledger must be a prefix of the compiled history, checksums
//!   matching.** Anything else -- an unknown version (written by a newer
//!   gateway), a checksum mismatch (edited migration files), a gap or
//!   reorder (manual tampering) -- is refused by `check` and by startup.
//!   There is no automatic downgrade and no "best effort" interpretation.
//! - **The migrator serializes with a session advisory lock** keyed to a
//!   stable, compile-time constant, so two migration jobs started
//!   simultaneously produce exactly one applier and one no-op observer.
//!   The lock is taken under the session's `lock_timeout`, and it is held on
//!   a connection the migrator detaches from the pool before it runs
//!   anything on it, so the lock dies with the session the moment the
//!   migrator returns or is cancelled -- on success, on every error path
//!   and mid-wait alike, with nothing to forget.
//! - **Migration statements run under their own bounded timeout**
//!   (`DATABASE_MIGRATION_STATEMENT_TIMEOUT_MS`), set with `SET LOCAL`
//!   inside each migration's transaction: long enough for real DDL, still
//!   finite, and it cannot leak into pooled sessions.
//! - **Names are fully qualified.** The migrator and the ledger queries
//!   spell out the `greengateway.` schema prefix; pooled sessions
//!   additionally pin `search_path` at connect time, so nothing depends on
//!   whatever the server or an attacker's defaults would resolve first.
//!
//! ## Redaction
//!
//! As everywhere in the PostgreSQL foundation: no SQL text, no query values,
//! and no database identifiers beyond the compile-time schema name cross an
//! error boundary; failures are classified and carry setting names, counts,
//! and reasons.

use std::{fmt, sync::LazyLock};

use sha2::{Digest, Sha256};

use super::contraction::{Contraction, ContractionRefusal};
use crate::config::{Config, DatabaseSettings};

/// The one schema every cluster-mode object lives in. Pinned here, pinned in
/// pooled sessions' `search_path`, and pinned in the migration SQL; nothing
/// resolves objects through ambient defaults.
pub const SCHEMA_NAME: &str = "greengateway";

/// The ledger: one row per applied migration. Created by the migrator's
/// bootstrap (which runs as the DDL-capable migration role), read by every
/// replica's validate-only startup check and by PR 14's readiness probe
/// (`ha_status.rs`), which re-reads its extent while the replica serves.
pub(crate) const LEDGER_TABLE: &str = "greengateway.schema_migrations";

/// The advisory-lock key, derived once from the lock's name so two binaries
/// of different versions still agree on it. The top bit is cleared to keep
/// the value a positive i64 on every platform.
static MIGRATION_LOCK_KEY: LazyLock<i64> = LazyLock::new(|| {
    let digest = Sha256::digest(b"greengateway.schema-migrations");
    let mut value = [0_u8; 8];
    value.copy_from_slice(&digest[..8]);
    value[0] &= 0x7f;
    i64::from_be_bytes(value)
});

/// The migrator's advisory-lock key, for the one other decision that must
/// not interleave with a migration: raising the durable contract fence
/// (`storage::postgres_membership`), which takes the same key as a shared
/// transaction-level try-lock and refuses while a migrator holds it. Shared,
/// so two raises do not refuse each other; the migrator's lock is exclusive.
#[cfg(feature = "postgres")]
pub(crate) fn migration_lock_key() -> i64 {
    *MIGRATION_LOCK_KEY
}

/// One embedded migration. Constructed only by [`MANIFEST`] (and by tests);
/// the checksum is computed from the SQL at construction so a build and its
/// ledger always agree on what a migration's bytes are.
#[derive(Clone)]
pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    sql: &'static str,
    checksum: String,
    /// The hex SHA-256 of `sql` at the time the migration was added, pinned
    /// by `migration_checksums_match_their_pinned_literals` so editing the
    /// SQL without deliberately updating the literal fails the suite. The
    /// runtime compares the computed checksum against every deployment's
    /// ledger, so editing an applied migration fails every `check`.
    pinned_checksum: &'static str,
    /// What the migration removes, when it removes anything: the migrator
    /// then raises the durable contract fence in the migration's own
    /// transaction before its SQL runs (`storage::contraction`). `None` for
    /// an additive migration, which every shipped one is.
    contraction: Option<Contraction>,
}

impl Migration {
    pub(super) const fn new(version: i64, name: &'static str, sql: &'static str) -> Self {
        Self {
            version,
            name,
            sql,
            // Filled by `finalize` below; a `const fn` cannot hash.
            checksum: String::new(),
            pinned_checksum: "",
            contraction: None,
        }
    }

    /// Compute the checksum the manifest was declared without. A
    /// `LazyLock` construction can hash; a `const` one cannot, so the
    /// manifest is declared with [`Migration::new`] and finalized here.
    pub(super) fn finalize(mut self) -> Self {
        self.checksum = hex_checksum(self.sql);
        self
    }

    pub(super) fn current_checksum(&self) -> &str {
        &self.checksum
    }

    fn with_pinned_checksum(mut self, pinned: &'static str) -> Self {
        self.pinned_checksum = pinned;
        self
    }

    /// Declare that this migration removes what `contraction` describes. A
    /// reviewed change: the descriptor names whom the raised fence keeps
    /// out, and `contraction::tests` pins every shipped one to a fence this
    /// build itself meets.
    #[cfg(test)]
    pub(super) fn contracting(mut self, contraction: Contraction) -> Self {
        self.contraction = Some(contraction);
        self
    }

    #[cfg(test)]
    pub(super) fn contraction(&self) -> Option<&Contraction> {
        self.contraction.as_ref()
    }
}

fn hex_checksum(sql: &str) -> String {
    hex::encode(Sha256::digest(sql.as_bytes()))
}

/// The embedded, ordered manifest: append only, never edit an applied entry,
/// never reorder, keep the versions contiguous and increasing.
static MANIFEST: LazyLock<Vec<Migration>> = LazyLock::new(|| {
    vec![
        Migration::new(
            1,
            "cluster_foundation",
            include_str!("migrations/0001_cluster_foundation.sql"),
        )
        .finalize()
        .with_pinned_checksum("2b8d809a08d5253a6dffb01033587ea3ad5b4152745e92044331639fd87bf13d"),
        Migration::new(
            2,
            "audit_events",
            include_str!("migrations/0002_audit_events.sql"),
        )
        .finalize()
        .with_pinned_checksum("b48d999c02476e18dedcd5c67d99fe0d5eebdcf5be756c88a6dd2e9bc09ac1ca"),
        Migration::new(
            3,
            "audit_stream_state",
            include_str!("migrations/0003_audit_stream_state.sql"),
        )
        .finalize()
        .with_pinned_checksum("cd4a959d338c06997cbb4ef06e5197de11312501135ec527a8df80c3dd96d062"),
        Migration::new(
            4,
            "policy_control_plane",
            include_str!("migrations/0004_policy_control_plane.sql"),
        )
        .finalize()
        .with_pinned_checksum("e4df4506f452de59d4686c8064b7cac1813a3f88ad5908fa9e59fd3a1ad137ab"),
        Migration::new(
            5,
            "tools_control_plane",
            include_str!("migrations/0005_tools_control_plane.sql"),
        )
        .finalize()
        .with_pinned_checksum("5d6d2149e7dd714bf4dfeb5537d5b1d048170c8cffbc11a428e5890ed3ba4cd7"),
        Migration::new(
            6,
            "connections_control_plane",
            include_str!("migrations/0006_connections_control_plane.sql"),
        )
        .finalize()
        .with_pinned_checksum("46209bad8cf579733ab7996194f76e972ff0dec102fe5299e9de8c2dc33ac32a"),
        Migration::new(
            7,
            "service_tokens",
            include_str!("migrations/0007_service_tokens.sql"),
        )
        .finalize()
        .with_pinned_checksum("ea451758adee74af5f71a842c4ea6b11bb6485a259dc3a8dcdcb778b37afb2ad"),
        Migration::new(
            8,
            "limits_and_leases",
            include_str!("migrations/0008_limits_and_leases.sql"),
        )
        .finalize()
        .with_pinned_checksum("5b7050a2e85f32a0f183dc2bd1ca2307e1377245452fd05566bfa0844d8453b5"),
        Migration::new(
            9,
            "discovery_projector",
            include_str!("migrations/0009_discovery_projector.sql"),
        )
        .finalize()
        .with_pinned_checksum("a13f87e19303cb8f37fa06b447bebf04bf37d6b85636f8a0b872e843f30d54e3"),
        Migration::new(
            10,
            "cluster_membership",
            include_str!("migrations/0010_cluster_membership.sql"),
        )
        .finalize()
        .with_pinned_checksum("74b264596e14a1a01b17c212c558051c6fc74f340c0e238597b75d77362974d8"),
        Migration::new(
            11,
            "discovery_lifecycle",
            include_str!("migrations/0011_discovery_lifecycle.sql"),
        )
        .finalize()
        .with_pinned_checksum("62867cfebe55b9a31f2aa010add3c6b71ba3adaabb84d356936ead2836583787"),
        Migration::new(
            12,
            "connection_additional_headers",
            include_str!("migrations/0012_connection_additional_headers.sql"),
        )
        .finalize()
        .with_pinned_checksum("223e70073aceb9fd722db0f775ac86ea8b2ce05666ec6c39e714977f0d70b580"),
        Migration::new(
            13,
            "connection_overlays",
            include_str!("migrations/0013_connection_overlays.sql"),
        )
        .finalize()
        .with_pinned_checksum("511c1fc251b801a4054940a8482ac84d8d080610a14d7b8b102abb2427ef31a4"),
        Migration::new(
            14,
            "mcp_tool_annotations",
            include_str!("migrations/0014_mcp_tool_annotations.sql"),
        )
        .finalize()
        .with_pinned_checksum("b827ea92626782241b850f4e5041870da65c7a2f4e3ad18bd1215b2257cc092f"),
        Migration::new(
            15,
            "mcp_refresh_reasons",
            include_str!("migrations/0015_mcp_refresh_reasons.sql"),
        )
        .finalize()
        .with_pinned_checksum("24a309c77f0adb640ec1d4e417fb2dd4f666914e02aad069440d293a2a41e3ab"),
        Migration::new(
            16,
            "connection_change_evidence",
            include_str!("migrations/0016_connection_change_evidence.sql"),
        )
        .finalize()
        .with_pinned_checksum("dfa271439d8833474d2ce622e818ca52aca5710fab996a26218af0794a74bab4"),
        Migration::new(
            17,
            "cluster_member_capabilities",
            include_str!("migrations/0017_cluster_member_capabilities.sql"),
        )
        .finalize()
        .with_pinned_checksum("c40bc32a3dcbf77cbd0a7ad3ac3becc4e3abe3174347c52bd96fb996df79c89a"),
        Migration::new(
            18,
            "service_token_and_jwt_evidence",
            include_str!("migrations/0018_service_token_and_jwt_evidence.sql"),
        )
        .finalize()
        .with_pinned_checksum("717ae43889bebb583002601a8515e62d5b7d705b22faa195b6e9d760f2618cd0"),
        Migration::new(
            19,
            "admin_sessions",
            include_str!("migrations/0019_admin_sessions.sql"),
        )
        .finalize()
        .with_pinned_checksum("07dee52102212e57dd2055bc7680e2c7bda1f8d17d2f647535a98f12a57be41c"),
        Migration::new(
            20,
            "contract_fence",
            include_str!("migrations/0020_contract_fence.sql"),
        )
        .finalize()
        .with_pinned_checksum("9e8e98b32ce743e691a1767677223b5fa57e287067cc74e627c1c0ecaa84e538"),
        Migration::new(
            21,
            "authority_event_journal",
            include_str!("migrations/0021_authority_event_journal.sql"),
        )
        .finalize()
        .with_pinned_checksum("336ccd5be1bf7995b19b94d73d8f480dc66a1c0bb730b651931d84a01e59e468"),
        Migration::new(
            22,
            "policy_drafts",
            include_str!("migrations/0022_policy_drafts.sql"),
        )
        .finalize()
        .with_pinned_checksum("eeecf38667f534033fbfff0a1496ab591e904b19554fef096e6eddf0c523864e"),
        Migration::new(
            23,
            "document_and_catalog_change_evidence",
            include_str!("migrations/0023_document_and_catalog_change_evidence.sql"),
        )
        .finalize()
        .with_pinned_checksum("884cd1b1a65f58a4efc0a11564cc8d84a27bce9c4f4c228d69e6d4479f7ce07b"),
        Migration::new(
            24,
            "authority_evidence_actor_metadata",
            include_str!("migrations/0024_authority_evidence_actor_metadata.sql"),
        )
        .finalize()
        .with_pinned_checksum("5e85125a700f116dcc4b1b922d00322d40ed2253b77d6e7638198918a1238688"),
        // The first migration a prepared release approved before any build
        // applied it (issue #426): these are the bytes, and this the
        // checksum, its `approved_extensions` carries. See
        // `ROLLING_MIGRATIONS` below.
        Migration::new(
            25,
            "catalog_change_evidence_actor_metadata",
            include_str!("migrations/0025_catalog_change_evidence_actor_metadata.sql"),
        )
        .finalize()
        .with_pinned_checksum("7d7458311798be0ee0346fff70581300a4d29984ba90d51cd3bccbd00a9ee84f"),
        Migration::new(
            26,
            "admin_session_evidence_journal",
            include_str!("migrations/0026_admin_session_evidence_journal.sql"),
        )
        .finalize()
        .with_pinned_checksum("40c65674b78059e9b60f0861f96eb9c02dab758e5ded580ba27639e59045f6ae"),
        Migration::new(
            27,
            "service_token_issue_evidence",
            include_str!("migrations/0027_service_token_issue_evidence.sql"),
        )
        .finalize()
        .with_pinned_checksum("47cf1be700027c1798c0e03c8f9b25c47b379043f2effe02396dafb174f0c786"),
        Migration::new(
            28,
            "connection_create_replace_evidence",
            include_str!("migrations/0028_connection_create_replace_evidence.sql"),
        )
        .finalize()
        .with_pinned_checksum("5c71255cbf8f40f95a44ef7bc38bce221cbc7117b8fb3b89a6e9fca566ec605e"),
        Migration::new(
            29,
            "policy_test_suites",
            include_str!("migrations/0029_policy_test_suites.sql"),
        )
        .finalize()
        .with_pinned_checksum("668b382f85e96c9d29de4ed1bfb0f76b9bb7527be0fdabff877ff08d73ee5a8f"),
        Migration::new(
            30,
            "policy_replay_jobs",
            include_str!("migrations/0030_policy_replay_jobs.sql"),
        )
        .finalize()
        .with_pinned_checksum("738505980f1ff1a51e0845b10064f1c6f4005ff7100acce8b15dd8633a4c113c"),
        Migration::new(
            31,
            "policy_analysis_suppressions",
            include_str!("migrations/0031_policy_analysis_suppressions.sql"),
        )
        .finalize()
        .with_pinned_checksum("21a4635ecdbb9ff352c29531ba454f03575e32c9f37ed673f7f95eec480d441d"),
        Migration::new(
            32,
            "document_and_catalog_evidence_journal",
            include_str!("migrations/0032_document_and_catalog_evidence_journal.sql"),
        )
        .finalize()
        .with_pinned_checksum("d0d858a1951e685832d0047b4963d1c4278f5603da9eeb680380e37343777b47"),
        Migration::new(
            33,
            "admin_session_evidence_actor",
            include_str!("migrations/0033_admin_session_evidence_actor.sql"),
        )
        .finalize()
        .with_pinned_checksum("df9f32836823b3a7544061f015c020d67c3afa75fabcc36dc187990693a73b76"),
        Migration::new(
            34,
            "connection_mutation_approvals",
            include_str!("migrations/0034_connection_mutation_approvals.sql"),
        )
        .finalize()
        .with_pinned_checksum("55acc97a426c487820b02c33c23720163ca54cb2c76b39d2f9f97a4dfbd49ef1"),
        Migration::new(
            35,
            "mutation_approval_prepare_evidence",
            include_str!("migrations/0035_mutation_approval_prepare_evidence.sql"),
        )
        .finalize()
        .with_pinned_checksum("f8c7c10d1d4fe92e36debb396daafb300805d597a3e4f429b30e72e2710efc32"),
        Migration::new(
            36,
            "caller_operation_bindings",
            include_str!("migrations/0036_caller_operation_bindings.sql"),
        )
        .finalize()
        .with_pinned_checksum("9a2965fceb62b36abea9c58841df092b1c97db24259d20a0301ffc0d3a523a31"),
        Migration::new(
            37,
            "rule_suggestion_bindings",
            include_str!("migrations/0037_rule_suggestion_bindings.sql"),
        )
        .finalize()
        .with_pinned_checksum("be12cdb646c63275cdc768c0d3d44aed97c7859e58dde406b1ab3ed51d8d5c90"),
        Migration::new(
            38,
            "policy_evidence_runs",
            include_str!("migrations/0038_policy_evidence_runs.sql"),
        )
        .finalize()
        .with_pinned_checksum("87529c2816ce9f46dd1434388d537293de75f267a5be207e5fe03400fa0b7e85"),
        Migration::new(
            39,
            "policy_approvals_and_token_names",
            include_str!("migrations/0039_policy_approvals_and_token_names.sql"),
        )
        .finalize()
        .with_pinned_checksum("d57e1046e8d3360493efcee9d59036382bd2fc90e666ad033fa5dde1857ddc9a"),
    ]
});

/// An additive migration recognized by a prepared binary, but not executable
/// by that binary's migrator. Recognition pins the exact reviewed SQL digest;
/// a version range alone never authorizes an unknown migration.
#[derive(Clone, Copy)]
struct ApprovedExtension {
    version: i64,
    checksum: &'static str,
}

/// Serving requires BOTH contracts after validating the complete history.
/// These bounds are deliberately independent of the executable manifest:
/// adding SQL must not implicitly declare existing readers/writers compatible.
struct SchemaCompatibility {
    read: (i32, i32),
    write: (i32, i32),
    approved_extensions: &'static [ApprovedExtension],
}

impl SchemaCompatibility {
    fn serving_range(&self) -> (i32, i32) {
        (self.read.0.max(self.write.0), self.read.1.min(self.write.1))
    }

    fn permits(&self, version: i64) -> bool {
        let (minimum, maximum) = self.serving_range();
        version >= i64::from(minimum) && version <= i64::from(maximum)
    }
}

// This build serves exactly schema 39. The move from 38 to 39 (requests for a
// second person's approval of a policy change, service-token names and the
// audit request-ID index) is coordinated: no release approved migration 39's
// checksum before a build applied it, so no schema-38 build has an overlap
// window across it. A schema-38 binary left serving after migration 39 would
// commit policy changes without asking for the approval a schema-39 one
// requires, and issue tokens without their names.
// The move from 37 to 38 (stored,
// owner-scoped policy evidence runs, #243 item 20, and nullable
// resource-snapshot pin columns on drafts and replay jobs, #243 items 8 and
// 9) is coordinated: no release approved migration 38's checksum before a
// build applied it, so no schema-37 build has an overlap window across it.
// Nothing writes the new table or columns yet, but a schema-37 binary left
// serving after migration 38 would keep serving a schema its contract no
// longer names, and the release that stores runs carries no schema step of
// its own.
// The move from 36 to 37 (discovery
// suggestions bound to the policy and resources they were generated from,
// #243 item 19) is coordinated: no release approved migration 37's checksum
// before a build applied it, so no schema-36 build has an overlap window
// across it. A schema-36 binary left serving after migration 37 would write
// unbound suggestions and accept them without the freshness check this
// build applies.
// The move from 35 to 36 (caller
// operation IDs bound to a request digest, #425) is coordinated for one
// reason: no release approved migration 36's checksum before a build applied
// it, so no schema-35 build has an overlap window across it
// (`an_unapproved_migration_has_no_overlap_window_so_it_cannot_roll`). It is
// not that a schema-35 writer would write something migration 36 refuses: it
// reserves only keyed revokes and keyed prepares, with no digest, which
// migration 36 still admits.
// Migration 35 was coordinated too: drain schema-34 replicas before
// migration 35 reserves existing caller IDs. Later writes by an old keyed
// revoke endpoint would bypass the shared namespace.
// Schema 34 introduced mutation approvals in the
// Connection-owned table, and schema 33 has no approved extension for it.
// Drain schema-33 replicas before applying migration 34.
// Schema 32 writers would omit the actor on grants, replacements and system
// withdrawals. Drain the fleet before applying migration 33.
// The move from 31 to 32 (policy, tools and catalog change evidence in the
// authority-event journal, and the document actor in migration 24's
// vocabulary, #425) is coordinated, without an overlap: a schema-31 binary
// left serving after migration 32 would commit policy, tools and catalog
// changes whose evidence is never journaled, so the dispatcher would never
// deliver them, and would keep writing service-token callers' document rows
// in the old vocabulary, which migration 32's CHECK refuses for new rows.
//
// The move from 30 to 31 (policy analysis suppressions, #243 slice 15) was
// coordinated too: a schema-30 binary left serving after migration 31 would
// analyze policies without the suppressions other replicas record, so one
// finding would read as suppressed through one replica and as open through
// another.
//
// The move from 29 to 30 (durable policy replay jobs, #243) was coordinated
// too: a schema-29 binary left serving after migration 30 would still answer
// every cluster replay route `503` while the new fleet admits jobs into the
// shared table, so one deployment would give two answers for the same job.
//
// The move from 28 to 29 (the stored policy test suite, #243) was coordinated
// too: a schema-28 binary left serving after migration 29 would serve no
// suite routes and run no stored suite, so replicas behind one load balancer
// would answer the same request differently.
//
// The move from 27 to 28 (Connection create, replace and credential binding
// change evidence, #425) was coordinated too: a schema-27 binary left serving
// after migration 28 would create and replace Connections, and change their
// credential authority, without evidence or a journaled event, so a
// Connection created during the overlap would start its evidence at a later
// change, and a schema-28 binary cannot record a create or replace against a
// schema-27 table, whose CHECK refuses the row.
//
// The step from 24 to 25 rolled, between migration 25's prepared release and
// its successor, the last build whose manifest ended at 25: the prepared
// build serves schema 24 and, by migration 25's exact checksum, schema 25, so
// the migration role ran the successor's `migrate up` while the prepared
// replicas served, and both wrote the one table that migration changes with
// the same explicit column list (`connections::pg_store::
// record_catalog_change_evidence`). This build is not that successor: it
// carries migration 25 byte for byte, so its migrator records the approved
// checksum, but it serves only schema 39, so from a prepared fleet it is a
// coordinated drain/migrate/restart like every other step.
// That shared column list left out the three columns; this build's catalog
// writer records all three.
// `migration_twenty_five_is_the_extension_its_prepared_release_approved` pins
// the manifest entry to the checksum that release approved, and the
// published matrix's rolling step to both.
//
// Every other move of the schema point was coordinated, without an
// overlap: from 15 to 16 (#425), from 16 to 17 (member capability
// advertisements, #426 PR 1), from 17 to 18 (service-token and JWT revocation
// change evidence, #425 PR 2b), from 18 to 19 (shared admin sessions, #424),
// from 19 to 20 (the durable contract fence, #426 PR 3), from 20 to 21 (the
// authority-event journal, #425 PR 3), from 21 to 22 (server-side policy
// drafts, #243 slice 9), from 22 to 23 (policy, tools and catalog change
// evidence, #425 PR 2c), from 23 to 24 (the actor metadata of the
// journaled authority evidence, #425), from 25 to 26 (admin session evidence
// in the authority-event journal, with capacity held for every session's
// withdrawal, #425), from 26 to 27 (service-token issue evidence, #425),
// from 27 to 28, from 28 to 29, from 29 to 30, from 30 to 31, from 31 to
// 32, from 36 to 37, from 37 to 38 and from 38 to 39. A schema-26 binary left serving after migration 27 would issue tokens
// without their evidence, and a schema-25 binary left serving after
// migration 26 would grant and withdraw admin sessions without journaling
// their evidence. A schema-23 binary must not keep writing evidence after
// migration 24: its Connection, service-token and JWT revocation rows would
// record no actor kind, auth mode or issuer. A schema-22 binary would also
// commit policy, tools and catalog changes without their evidence, and a
// schema-20 one would write evidence that is never journaled. The fence keeps
// covering every binary that can serve this database: none that predates it
// accepts this ledger either.
const BINARY_SCHEMA_COMPATIBILITY: SchemaCompatibility = SchemaCompatibility {
    read: (39, 39),
    write: (39, 39),
    approved_extensions: &[],
};

/// The migrations of [`MANIFEST`] that a prepared release approved, by exact
/// version and checksum, before any build applied them (issue #426): the
/// schema steps to them roll instead of draining the fleet. Each entry is the
/// descriptor that release carried in its own `approved_extensions`.
/// Test-only: the migrator needs nothing beyond the manifest, and this record
/// keeps the manifest entry, the approval and the published matrix from
/// drifting apart.
#[cfg(test)]
const ROLLING_MIGRATIONS: &[ApprovedExtension] = &[ApprovedExtension {
    version: 25,
    checksum: "7d7458311798be0ee0346fff70581300a4d29984ba90d51cd3bccbd00a9ee84f",
}];

/// The reviewed source of an approved extension: what its successor adds to
/// its manifest byte for byte. Test-only, so a prepared binary never carries
/// SQL its migrator must not run.
#[cfg(test)]
struct ExtensionSource {
    version: i64,
    name: &'static str,
    sql: &'static str,
}

/// The sources of [`BINARY_SCHEMA_COMPATIBILITY`]'s approved extensions, in
/// the same order. Empty: this build approves nothing above its manifest.
#[cfg(test)]
const APPROVED_EXTENSION_SOURCES: &[ExtensionSource] = &[];

/// The intersection of the explicit read/write contracts, advertised to the
/// roster. This is a summary, not proof of ledger integrity, permission to
/// write a gated operation (`storage/compatibility.rs`), or permission to
/// contract the schema. The shipped contract accepts only schema 39.
pub(crate) fn schema_version_range() -> (i32, i32) {
    BINARY_SCHEMA_COMPATIBILITY.serving_range()
}

/// What `check` (and startup validation) concluded about the schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SchemaStatus {
    /// The ledger is a checksum-matching prefix covering the whole manifest.
    Current,
    /// The database answers but carries no ledger at all: `migrate up` has
    /// never run here.
    NotInitialized,
    /// The ledger is valid but behind the manifest by `missing` migrations.
    NeedsUpgrade { applied: usize, missing: usize },
}

/// How the ledger disagrees with this binary's manifest. Every variant is a
/// refuse-to-serve condition; none is repaired automatically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LedgerProblem {
    /// A ledger row names a version this binary does not carry: written by a
    /// newer gateway. Serving on would mean guessing at a schema this
    /// binary cannot fully understand.
    UnknownVersion,
    /// A known version's stored checksum differs from the embedded SQL: the
    /// migration files were edited after being applied somewhere.
    ChecksumMismatch,
    /// The ledger's versions do not form an increasing, gap-free prefix of
    /// the manifest: rows were deleted or reordered by hand.
    NotAPrefix,
    /// History is recognized, but this binary cannot both read and write it.
    ReadWriteIncompatible,
}

impl fmt::Display for LedgerProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVersion => formatter.write_str(
                "the schema ledger contains a migration this gateway build does not carry; \
                 it was written by a newer gateway — upgrade this gateway before serving",
            ),
            Self::ChecksumMismatch => formatter.write_str(
                "a recorded migration checksum does not match this build's migration SQL; \
                 applied migrations are immutable — restore the original migration files \
                 or restore the database from backup",
            ),
            Self::NotAPrefix => formatter.write_str(
                "the schema ledger is not an ordered, gap-free prefix of this build's \
                 migrations; it was modified outside the migrator — restore it from backup",
            ),
            Self::ReadWriteIncompatible => formatter.write_str(
                "the recognized schema is outside this build's read/write compatibility contract; \
                 use a compatible gateway build without rewinding security state",
            ),
        }
    }
}

/// Validate a ledger read back from the database against a manifest.
///
/// Pure, so the tamper/dirty/too-new matrix is unit-tested without any
/// database: `applied` is the ordered `(version, checksum)` rows.
pub(crate) fn validate_ledger(
    applied: &[(i64, String)],
    manifest: &[Migration],
) -> Result<SchemaStatus, LedgerProblem> {
    validate_history(applied, manifest, &[])?;
    if applied.len() == manifest.len() {
        Ok(SchemaStatus::Current)
    } else {
        Ok(SchemaStatus::NeedsUpgrade {
            applied: applied.len(),
            missing: manifest.len() - applied.len(),
        })
    }
}

/// Integrity is independent of whether this binary is permitted to serve.
/// Even an explicitly approved extension remains unavailable to `migrate up`,
/// which calls `validate_ledger` against executable SQL only.
fn validate_history(
    applied: &[(i64, String)],
    manifest: &[Migration],
    extensions: &[ApprovedExtension],
) -> Result<(), LedgerProblem> {
    for (index, (version, checksum)) in applied.iter().enumerate() {
        let expected = manifest
            .get(index)
            .map(|migration| (migration.version, migration.current_checksum()))
            .or_else(|| {
                index.checked_sub(manifest.len()).and_then(|index| {
                    extensions
                        .get(index)
                        .map(|entry| (entry.version, entry.checksum))
                })
            });
        let Some((expected_version, expected_checksum)) = expected else {
            return Err(LedgerProblem::UnknownVersion);
        };
        if *version != expected_version {
            if manifest.iter().any(|m| m.version == *version)
                || extensions.iter().any(|entry| entry.version == *version)
            {
                // A known version in the wrong place: reordered or gapped.
                return Err(LedgerProblem::NotAPrefix);
            }
            return Err(LedgerProblem::UnknownVersion);
        }
        // Check contiguity even if a compiled extension is misnumbered.
        if *version != i64::try_from(index + 1).unwrap_or(i64::MAX) {
            return Err(LedgerProblem::NotAPrefix);
        }
        if checksum != expected_checksum {
            return Err(LedgerProblem::ChecksumMismatch);
        }
    }
    Ok(())
}

fn validate_runtime_contract(
    applied: &[(i64, String)],
    manifest: &[Migration],
    contract: &SchemaCompatibility,
) -> Result<SchemaStatus, LedgerProblem> {
    validate_history(applied, manifest, contract.approved_extensions)?;
    let version = applied.last().map_or(0, |(version, _)| *version);
    if contract.permits(version) {
        Ok(SchemaStatus::Current)
    } else if applied.len() < manifest.len() {
        Ok(SchemaStatus::NeedsUpgrade {
            applied: applied.len(),
            missing: manifest.len() - applied.len(),
        })
    } else {
        Err(LedgerProblem::ReadWriteIncompatible)
    }
}

/// Startup and readiness share this verdict; neither trusts ledger extent
/// without the exact compiled checksums and both read/write bounds.
pub(crate) fn validate_runtime_ledger(
    applied: &[(i64, String)],
) -> Result<SchemaStatus, LedgerProblem> {
    validate_runtime_contract(applied, &MANIFEST, &BINARY_SCHEMA_COMPATIBILITY)
}

/// One extra row is enough to reject any history beyond the compiled list.
#[cfg(feature = "postgres")]
pub(crate) fn runtime_ledger_row_limit() -> usize {
    MANIFEST.len() + BINARY_SCHEMA_COMPATIBILITY.approved_extensions.len() + 1
}

// --- the CLI -----------------------------------------------------------------

/// What a completed `migrate` command reports. Display is the operator's
/// whole output: counts and statuses only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MigrateOutput {
    CheckCurrent,
    CheckNotInitialized,
    CheckNeedsUpgrade { applied: usize, missing: usize },
    UpToDate { applied: usize },
    Applied { applied: usize },
}

impl fmt::Display for MigrateOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CheckCurrent => formatter.write_str("schema: current"),
            Self::CheckNotInitialized => formatter.write_str(
                "schema: not initialized (run `gateway migrate up` from a migration job)",
            ),
            Self::CheckNeedsUpgrade { applied, missing } => write!(
                formatter,
                "schema: {missing} migration(s) unapplied after {applied} applied \
                 (run `gateway migrate up` from a migration job)"
            ),
            Self::UpToDate { applied } => {
                write!(
                    formatter,
                    "schema: already current at {applied} migration(s)"
                )
            }
            Self::Applied { applied } => {
                write!(formatter, "schema: applied {applied} migration(s)")
            }
        }
    }
}

impl MigrateOutput {
    /// The process exit status for a completed command. `check` is a gate:
    /// it exits zero only when the schema is current, so deployment scripts
    /// and CI can chain on it; the not-current outcomes print their status
    /// line and exit nonzero. `up` succeeds on every clean outcome
    /// (including "nothing to do"), because a no-op migration job is a
    /// successful one.
    pub(crate) fn exit_code(&self) -> i32 {
        match self {
            Self::CheckCurrent | Self::UpToDate { .. } | Self::Applied { .. } => 0,
            Self::CheckNotInitialized | Self::CheckNeedsUpgrade { .. } => 1,
        }
    }
}

/// A migration CLI or validation failure. Display names commands, settings,
/// and reasons -- never SQL text, identifiers beyond the schema name, or
/// query values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MigrateError {
    InvalidArguments,
    /// `migrate` was used while standalone mode is selected.
    ModeNotSelected,
    /// The configuration did not validate; carries the rendered problems
    /// (setting names and bounds only -- the same text a serving startup
    /// prints).
    ConfigurationInvalid(String),
    /// The database could not be reached within the bounded retry budget.
    DatabaseUnavailable,
    /// The connection could not even be attempted: a file or value the
    /// database settings name is unusable. Carries the reason a serving
    /// startup prints, which names the setting and never a value or path.
    DatabaseSettingsRejected(String),
    /// The database is bound to another deployment; neither `check` nor
    /// `up` may proceed against it.
    DeploymentMismatch {
        bound: String,
    },
    /// The ledger disagrees with this binary's manifest.
    LedgerInvalid(LedgerProblem),
    /// Applying a migration failed. The classified detail is logged at the
    /// failure site; this variant deliberately carries nothing else.
    ApplyFailed,
    /// A contracting migration was refused before it removed anything: its
    /// transaction rolled back, so the fence was not raised and the ledger
    /// stops at the migration before it. Migrations earlier in the same run
    /// stay committed.
    ContractionRefused {
        version: i64,
        refusal: ContractionRefusal,
    },
}

impl fmt::Display for MigrateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArguments => formatter.write_str(
                "invalid arguments; expected `gateway migrate check` or `gateway migrate up`",
            ),
            Self::ModeNotSelected => formatter.write_str(
                "`gateway migrate` requires STATE_BACKEND=postgres with DEPLOYMENT_ID and \
                 DATABASE_URL_FILE configured",
            ),
            Self::ConfigurationInvalid(problems) => formatter.write_str(problems),
            Self::DatabaseUnavailable => formatter.write_str(
                "the PostgreSQL database did not become reachable within the bounded retry \
                 budget; see DATABASE_STARTUP_RETRY_LIMIT",
            ),
            Self::DatabaseSettingsRejected(reason) => formatter.write_str(reason),
            Self::DeploymentMismatch { bound } => write!(
                formatter,
                "this database is bound to deployment '{bound}'; deployments never share a \
                 database, so `gateway migrate` refuses to run against it"
            ),
            Self::LedgerInvalid(problem) => {
                write!(formatter, "schema ledger invalid: {problem}")
            }
            Self::ApplyFailed => formatter.write_str(
                "applying a migration failed; every migration runs in one transaction, so \
                 the database is left at its previous schema version",
            ),
            Self::ContractionRefused { version, refusal } => write!(
                formatter,
                "migration {version} contracts the schema and was refused before it removed \
                 anything (the contract fence was not raised; the schema stays at version {}): \
                 {refusal}",
                version - 1
            ),
        }
    }
}

impl std::error::Error for MigrateError {}

/// Parse the `migrate` subcommand. `Some(true)` = `check`, `Some(false)` =
/// `up`, `None` = not a migrate command, `Err` = malformed.
fn parse_migrate_command<I>(arguments: I) -> Result<Option<bool>, MigrateError>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut arguments = arguments.into_iter();
    let Some(first) = arguments.next() else {
        return Ok(None);
    };
    if first != *"migrate" {
        return Ok(None);
    }
    let subcommand = arguments.next();
    if arguments.next().is_some() {
        return Err(MigrateError::InvalidArguments);
    }
    match subcommand.as_deref().and_then(|word| word.to_str()) {
        Some("check") => Ok(Some(true)),
        Some("up") => Ok(Some(false)),
        _ => Err(MigrateError::InvalidArguments),
    }
}

/// Parse and (when recognized) execute a `migrate` subcommand. Returns
/// `Ok(None)` when the arguments are not a `migrate` command, so startup
/// proceeds exactly as before.
pub(crate) async fn run_if_requested<I, F, E>(
    arguments: I,
    load_config: F,
) -> Result<Option<MigrateOutput>, MigrateError>
where
    I: IntoIterator<Item = std::ffi::OsString>,
    F: FnOnce() -> Result<Config, E>,
    E: fmt::Display,
{
    let Some(check_only) = parse_migrate_command(arguments)? else {
        return Ok(None);
    };
    let config = load_config().map_err(|error| {
        // Surface the real validation problems: a bounded-out
        // DATABASE_* setting misreported as "standalone mode selected"
        // would send an operator hunting the wrong setting.
        MigrateError::ConfigurationInvalid(error.to_string())
    })?;
    execute(&config, check_only).await.map(Some)
}

#[cfg(feature = "postgres")]
pub(crate) async fn execute(
    config: &Config,
    check_only: bool,
) -> Result<MigrateOutput, MigrateError> {
    use crate::config::StateBackend;

    if config.state_backend != StateBackend::Postgres {
        return Err(MigrateError::ModeNotSelected);
    }
    let foundation = super::postgres::PostgresFoundation::establish(config)
        .await
        .map_err(foundation_refusal)?;

    if check_only {
        return match read_and_validate(foundation.pool()).await? {
            // A current schema carries the deployment binding (0007): a
            // database bound to another deployment is not "current" for
            // this one. An older schema reports the upgrade it needs first.
            SchemaStatus::Current => {
                // Validation only: read the binding, never write it. An
                // unbound database is left for `migrate up` or startup to
                // claim, and a read-only check role can run this.
                refuse_other_deployment_read_only(&foundation, config).await?;
                Ok(MigrateOutput::CheckCurrent)
            }
            SchemaStatus::NotInitialized => Ok(MigrateOutput::CheckNotInitialized),
            SchemaStatus::NeedsUpgrade { applied, missing } => {
                Ok(MigrateOutput::CheckNeedsUpgrade { applied, missing })
            }
        };
    }

    let output = apply_manifest(
        foundation.pool(),
        &config.database,
        &MANIFEST,
        config.cluster_member_stale_window(),
    )
    .await?;
    // The schema now carries the binding table; bind this deployment (a
    // first migration) or refuse another deployment's database.
    refuse_other_deployment(&foundation, config).await?;
    Ok(output)
}

/// Why no pool exists. Only an exhausted retry budget is about reaching the
/// database; reporting a refused file as that would send an operator to the
/// network.
#[cfg(feature = "postgres")]
fn foundation_refusal(error: super::postgres::PostgresFoundationError) -> MigrateError {
    use super::postgres::PostgresFoundationError;
    match error {
        PostgresFoundationError::SettingFile { .. }
        | PostgresFoundationError::DsnRejected { .. }
        | PostgresFoundationError::TlsRejected { .. } => {
            MigrateError::DatabaseSettingsRejected(error.to_string())
        }
        _ => MigrateError::DatabaseUnavailable,
    }
}

/// Bind the database to this deployment, or refuse one bound elsewhere.
#[cfg(feature = "postgres")]
async fn refuse_other_deployment(
    foundation: &super::postgres::PostgresFoundation,
    config: &Config,
) -> Result<(), MigrateError> {
    let deployment_id = config
        .deployment_id
        .as_deref()
        .ok_or(MigrateError::ModeNotSelected)?;
    super::postgres::bind_deployment(foundation.pool(), deployment_id)
        .await
        .map_err(|error| match error {
            super::postgres::DeploymentBindingError::Mismatch { bound } => {
                MigrateError::DeploymentMismatch { bound }
            }
            super::postgres::DeploymentBindingError::Store(_) => MigrateError::DatabaseUnavailable,
        })
}

/// Refuse a database bound to another deployment, reading the binding
/// only: `migrate check` must not write, and must not claim an unbound
/// database for whichever deployment ran the check.
#[cfg(feature = "postgres")]
async fn refuse_other_deployment_read_only(
    foundation: &super::postgres::PostgresFoundation,
    config: &Config,
) -> Result<(), MigrateError> {
    let deployment_id = config
        .deployment_id
        .as_deref()
        .ok_or(MigrateError::ModeNotSelected)?;
    match super::postgres::read_deployment_binding(foundation.pool()).await {
        Ok(Some(bound)) if bound != deployment_id => {
            Err(MigrateError::DeploymentMismatch { bound })
        }
        Ok(_) => Ok(()),
        Err(_) => Err(MigrateError::DatabaseUnavailable),
    }
}

/// Read the ledger against executable migrations for CLI/import preflight.
#[cfg(feature = "postgres")]
pub(crate) async fn read_and_validate(
    pool: &deadpool_postgres::Pool,
) -> Result<SchemaStatus, MigrateError> {
    read_schema(pool, |rows| validate_ledger(rows, &MANIFEST)).await
}

/// Startup validates history and the serving contract, separately from what
/// this binary's migrator can apply. Application replicas perform no DDL.
#[cfg(feature = "postgres")]
pub(crate) async fn read_and_validate_runtime(
    pool: &deadpool_postgres::Pool,
) -> Result<SchemaStatus, MigrateError> {
    read_schema(pool, validate_runtime_ledger).await
}

#[cfg(feature = "postgres")]
type LedgerValidator = fn(&[(i64, String)]) -> Result<SchemaStatus, LedgerProblem>;

#[cfg(feature = "postgres")]
async fn read_schema(
    pool: &deadpool_postgres::Pool,
    validate: LedgerValidator,
) -> Result<SchemaStatus, MigrateError> {
    let client = acquire(pool).await?;
    let outcome = match read_ledger(&client).await? {
        LedgerRead::Table(rows) => validate(&rows).map_err(MigrateError::LedgerInvalid),
        LedgerRead::TableMissing => Ok(SchemaStatus::NotInitialized),
    };
    // A ledger that was read and judged publishes the verdict; a ledger
    // that could not be read publishes nothing, because "the authority is
    // unreachable" is not "the schema is incompatible" and overwriting the
    // gauge with `0` would make an outage look like a bad deployment.
    match &outcome {
        Ok(status) => record_schema_compatible(*status == SchemaStatus::Current),
        Err(MigrateError::LedgerInvalid(_)) => record_schema_compatible(false),
        Err(_) => {}
    }
    outcome
}

/// Publish whether the ledger is one this binary can serve on
/// (issue #241, PR 14).
///
/// Set at startup validation and again by the readiness probe on every
/// re-read, because the fact can change under a serving replica: another
/// gateway migrating the database is what turns a `1` into a `0` without
/// this process doing anything. Both writers compare the same thing --
/// the ledger against this binary's manifest -- so they cannot disagree.
#[cfg(feature = "postgres")]
pub(crate) fn record_schema_compatible(compatible: bool) {
    ::metrics::gauge!(crate::metrics::SCHEMA_COMPATIBLE).set(if compatible { 1.0 } else { 0.0 });
}

/// Record how long the migrator waited for the schema advisory lock.
///
/// A failed wait is recorded too: an operator sizing the migration budget
/// needs the attempts that hit `lock_timeout` most of all.
#[cfg(feature = "postgres")]
pub(crate) fn record_migration_lock_wait(waited: std::time::Duration) {
    ::metrics::histogram!(crate::metrics::MIGRATION_LOCK_WAIT_SECONDS).record(waited.as_secs_f64());
}

enum LedgerRead {
    Table(Vec<(i64, String)>),
    TableMissing,
}

#[cfg(feature = "postgres")]
async fn acquire(
    pool: &deadpool_postgres::Pool,
) -> Result<deadpool_postgres::Object, MigrateError> {
    pool.get().await.map_err(|error| {
        tracing::error!(error = %error, "migration database checkout failed");
        MigrateError::DatabaseUnavailable
    })
}

#[cfg(feature = "postgres")]
async fn read_ledger(
    client: &deadpool_postgres::ClientWrapper,
) -> Result<LedgerRead, MigrateError> {
    let rows = client
        .query(
            &format!("SELECT version, checksum FROM {LEDGER_TABLE} ORDER BY version"),
            &[],
        )
        .await;
    match rows {
        Ok(rows) => Ok(LedgerRead::Table(
            rows.iter()
                .map(|row| (row.get::<_, i64>(0), row.get::<_, String>(1)))
                .collect(),
        )),
        // 42P01 undefined_table: the bootstrap has not run here.
        Err(error) if error.code().is_some_and(|state| state.code() == "42P01") => {
            Ok(LedgerRead::TableMissing)
        }
        Err(error) => {
            tracing::error!(error = %error, "schema ledger read failed");
            Err(MigrateError::ApplyFailed)
        }
    }
}

/// [`apply_manifest`] over the shipped manifest, judging a contraction's
/// roster against the stale window every test configuration carries
/// (`Config::test_defaults`). The production callers, `migrate up` and
/// development auto-migration, pass the configured window.
#[cfg(test)]
async fn apply_missing(
    pool: &deadpool_postgres::Pool,
    settings: &DatabaseSettings,
) -> Result<MigrateOutput, MigrateError> {
    apply_manifest(
        pool,
        settings,
        &MANIFEST,
        std::time::Duration::from_millis(crate::config::DEFAULT_CLUSTER_MEMBER_STALE_MS),
    )
    .await
}

/// Apply every migration of `manifest` the ledger is missing, under the
/// advisory lock. `manifest` is [`MANIFEST`] everywhere but the contraction
/// fixture's tests.
///
/// The lock lives on a connection **detached from the pool**
/// (`Object::take`) the moment it is checked out, before its session
/// budgets are widened or the lock is asked for, so it is released by the
/// session closing the moment this function returns or its future is
/// dropped -- success, error or cancellation, the lock wait included --
/// rather than by remembering to unlock on every path, and no connection
/// that ran the migrator's session settings or asked for its lock is ever
/// recycled. A second migrator started simultaneously waits
/// on the lock under the session's `lock_timeout`, then re-reads the ledger
/// and finds nothing left to do. Each migration runs in one transaction
/// with its ledger row and its own `SET LOCAL` statement/lock timeouts, so
/// a failure anywhere leaves the database at its previous schema version.
///
/// A contracting migration's transaction first raises the durable contract
/// fence, judging which roster rows are live against `member_stale_window`
/// on the database clock (`storage::contraction`); a refusal is
/// [`MigrateError::ContractionRefused`] and leaves the migrations before it
/// committed. A raise is logged and audited once its migration commits.
#[cfg(feature = "postgres")]
pub(super) async fn apply_manifest(
    pool: &deadpool_postgres::Pool,
    settings: &DatabaseSettings,
    manifest: &[Migration],
    member_stale_window: std::time::Duration,
) -> Result<MigrateOutput, MigrateError> {
    // The connection leaves the pool before anything runs on it, and never
    // comes back. `take` returns the bare client with no `await` after the
    // checkout, and dropping that client closes the session (deadpool's
    // wrapper aborts its connection task), which releases the advisory
    // lock: at every return below, and at every `await` this future can be
    // cancelled at, the budget setup and the lock wait included. A pooled
    // connection held here until the lock was granted would go back to the
    // pool by its own `Drop` on both of those: after a failed wait with the
    // widened budgets still set on it, and after a cancelled one with the
    // lock statement still queued, so that pooled session would take the
    // lock when the server granted it and keep it for as long as the pool
    // lived. The `lock_session` tests below stop the migrator there.
    let client = deadpool_postgres::Object::take(acquire(pool).await?);

    // This session never returns to the pool, so widening its budgets is
    // safe: they die with the connection. The advisory lock wait and the
    // bootstrap DDL run under the migration budget (N migrations could
    // legitimately hold the lock for N times the per-migration timeout),
    // not the pooled session's request-path lock_timeout -- a second
    // migrator waiting behind a slow first one must observe, not
    // spuriously fail.
    client
        .simple_query(&format!(
            "SET lock_timeout = {}; SET statement_timeout = {};",
            settings.migration_statement_timeout_ms * (manifest.len() as u64),
            settings.migration_statement_timeout_ms,
        ))
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "migration session budget setup failed");
            MigrateError::ApplyFailed
        })?;
    // `pg_advisory_lock` blocks until the lock is granted or the session's
    // `lock_timeout` fires, so the call's own duration *is* the wait. A
    // failed wait is recorded too: an operator sizing the migration budget
    // needs the attempts that hit the timeout most of all.
    let lock_wait = std::time::Instant::now();
    let locked = client
        .simple_query(&format!("SELECT pg_advisory_lock({})", *MIGRATION_LOCK_KEY))
        .await;
    record_migration_lock_wait(lock_wait.elapsed());
    locked.map_err(|error| {
        tracing::error!(error = %error, "migration advisory lock failed");
        MigrateError::ApplyFailed
    })?;

    bootstrap_ledger(&client).await?;

    let rows = match read_ledger(&client).await? {
        LedgerRead::Table(rows) => rows,
        LedgerRead::TableMissing => Vec::new(),
    };
    let status = validate_ledger(&rows, manifest).map_err(MigrateError::LedgerInvalid)?;
    let SchemaStatus::NeedsUpgrade { applied, .. } = status else {
        return Ok(MigrateOutput::UpToDate {
            applied: rows.len(),
        });
    };

    for migration in &manifest[applied..] {
        let fence = apply_migration(&client, migration, settings, member_stale_window).await?;
        tracing::info!(
            version = migration.version,
            name = migration.name,
            "applied schema migration"
        );
        if let Some(fence) = fence {
            super::contraction::record_contraction_fence(pool, migration, &fence).await;
        }
    }
    Ok(MigrateOutput::Applied {
        applied: manifest.len() - applied,
    })
}

/// Create the schema and ledger if absent. Runs as the DDL-capable migration
/// role; a runtime role without CREATE fails here, which is the no-DDL
/// boundary doing its job.
#[cfg(feature = "postgres")]
async fn bootstrap_ledger(client: &deadpool_postgres::ClientWrapper) -> Result<(), MigrateError> {
    client
        .batch_execute(&format!(
            "CREATE SCHEMA IF NOT EXISTS {SCHEMA_NAME}; \
             CREATE TABLE IF NOT EXISTS {LEDGER_TABLE} (\
                 version bigint PRIMARY KEY, \
                 name text NOT NULL, \
                 checksum text NOT NULL, \
                 applied_at timestamptz NOT NULL DEFAULT now(), \
                 applied_by text NOT NULL DEFAULT current_user\
             );"
        ))
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "schema bootstrap failed");
            MigrateError::ApplyFailed
        })
}

/// [`apply_migration`] for the tests that apply the shipped migrations one
/// at a time to stage an older schema, with the stale window every test
/// configuration carries (`Config::test_defaults`).
#[cfg(test)]
async fn apply_one(
    client: &deadpool_postgres::ClientWrapper,
    migration: &Migration,
    settings: &DatabaseSettings,
) -> Result<(), MigrateError> {
    apply_migration(
        client,
        migration,
        settings,
        std::time::Duration::from_millis(crate::config::DEFAULT_CLUSTER_MEMBER_STALE_MS),
    )
    .await
    .map(|_| ())
}

/// Apply one migration. For a contracting migration, returns where its
/// transaction left the durable contract fence, for the record made once it
/// committed.
#[cfg(feature = "postgres")]
async fn apply_migration(
    client: &deadpool_postgres::ClientWrapper,
    migration: &Migration,
    settings: &DatabaseSettings,
    member_stale_window: std::time::Duration,
) -> Result<Option<super::contraction::ContractionFence>, MigrateError> {
    // One transaction per migration, driven explicitly over this session:
    // BEGIN, the bounded timeouts, a contraction's fence raise, the
    // migration body, the ledger row, and COMMIT are one atomic unit, so a
    // failure anywhere rolls the whole migration back -- its fence raise
    // included -- and the database keeps its previous schema version.
    client.batch_execute("BEGIN").await.map_err(|error| {
        tracing::error!(error = %error, "migration transaction begin failed");
        MigrateError::ApplyFailed
    })?;
    match migration_transaction(client, migration, settings, member_stale_window).await {
        Ok(fence) => match client.batch_execute("COMMIT").await {
            // A failed COMMIT has already rolled the transaction back
            // server-side; the ledger was never durably written.
            Ok(()) => Ok(fence),
            Err(error) => {
                tracing::error!(error = %error, "migration commit failed");
                Err(MigrateError::ApplyFailed)
            }
        },
        Err(error) => {
            // Best-effort rollback; the session ends with the migrator's
            // connection regardless, and PostgreSQL discards an abandoned
            // transaction either way.
            let _ = client.batch_execute("ROLLBACK").await;
            Err(error)
        }
    }
}

/// The statements inside one migration's transaction, after BEGIN and
/// before COMMIT.
#[cfg(feature = "postgres")]
async fn migration_transaction(
    client: &deadpool_postgres::ClientWrapper,
    migration: &Migration,
    settings: &DatabaseSettings,
    member_stale_window: std::time::Duration,
) -> Result<Option<super::contraction::ContractionFence>, MigrateError> {
    // `SET LOCAL`: bounded to this transaction, cannot leak into the pooled
    // session, and covers exactly the statements that need the larger
    // budget. The lock timeout matches, so DDL blocked by a stray lock
    // fails bounded rather than queuing past the operator's patience.
    client
        .batch_execute(&format!(
            "SET LOCAL statement_timeout = {}; SET LOCAL lock_timeout = {};",
            settings.migration_statement_timeout_ms, settings.migration_statement_timeout_ms
        ))
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "migration timeout setup failed");
            MigrateError::ApplyFailed
        })?;
    // Nothing is removed before the fence keeps out every build that still
    // needs it: the raise runs first, under the same timeouts, and commits
    // or rolls back with the SQL below.
    let fence = match &migration.contraction {
        Some(contraction) => Some(
            super::contraction::raise_fence_before_contracting(
                client,
                migration.version,
                contraction,
                member_stale_window,
            )
            .await?,
        ),
        None => None,
    };
    client.batch_execute(migration.sql).await.map_err(|error| {
        tracing::error!(error = %error, version = migration.version, "migration statement failed");
        MigrateError::ApplyFailed
    })?;
    client
        .execute(
            &format!("INSERT INTO {LEDGER_TABLE} (version, name, checksum) VALUES ($1, $2, $3)"),
            &[&migration.version, &migration.name, &migration.checksum],
        )
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "migration ledger insert failed");
            MigrateError::ApplyFailed
        })?;
    Ok(fence)
}

/// How many migrations this build carries; startup errors name the count so
/// an operator can see the gap without access to the manifest.
pub(crate) fn manifest_len() -> usize {
    MANIFEST.len()
}

/// Development auto-migration: run the same `migrate up` the CLI runs, from
/// the serving process, with the same configuration (a contraction's roster
/// is judged against this process's `CLUSTER_MEMBER_STALE_MS`). Production
/// pods validate only; this path exists for single-process development
/// databases and is opt-in through `DATABASE_AUTO_MIGRATE`.
///
/// A ledger this build already serves is left alone. A prepared build serves
/// its approved extension without carrying its SQL, so the strict migrator
/// would refuse a database the serving validation after it accepts, and
/// auto-migration must not refuse what validate-only startup serves. Every
/// other ledger takes the migrator's path, refusals included.
#[cfg(feature = "postgres")]
pub(crate) async fn auto_migrate(
    pool: &deadpool_postgres::Pool,
    config: &Config,
) -> Result<(), MigrateError> {
    if read_and_validate_runtime(pool).await? == SchemaStatus::Current {
        return Ok(());
    }
    apply_manifest(
        pool,
        &config.database,
        &MANIFEST,
        config.cluster_member_stale_window(),
    )
    .await
    .map(|_| ())
}

/// [`auto_migrate`] for the suites that set up a database from its
/// settings alone. They migrate the shipped manifest with the stale window
/// every test configuration carries (`Config::test_defaults`), so this does
/// for them exactly what `auto_migrate` would.
#[cfg(test)]
pub(crate) async fn apply_missing_for_startup(
    pool: &deadpool_postgres::Pool,
    settings: &DatabaseSettings,
) -> Result<(), MigrateError> {
    if read_and_validate_runtime(pool).await? == SchemaStatus::Current {
        return Ok(());
    }
    apply_missing(pool, settings).await.map(|_| ())
}

/// Translate an auto-migration failure into the foundation's startup error.
/// Ledger problems keep their specific text; an apply failure is its own
/// condition (it was a write attempt, not a validation), and so is a refused
/// contraction, which wrote nothing and was logged with its reason; anything
/// else was a store failure, already logged at its site.
#[cfg(feature = "postgres")]
pub(crate) fn startup_migration_failure(
    error: MigrateError,
) -> super::postgres::PostgresFoundationError {
    match error {
        MigrateError::LedgerInvalid(problem) => {
            super::postgres::PostgresFoundationError::SchemaInvalid { problem }
        }
        MigrateError::ApplyFailed | MigrateError::ContractionRefused { .. } => {
            super::postgres::PostgresFoundationError::SchemaMigrationFailed
        }
        _ => super::postgres::PostgresFoundationError::SchemaCheckFailed,
    }
}

/// The shipped manifest, for the contraction fixture's tests.
#[cfg(test)]
pub(super) fn shipped_manifest() -> &'static [Migration] {
    &MANIFEST
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn migration_checksums_match_their_pinned_literals() {
        for migration in MANIFEST.iter() {
            assert_eq!(
                migration.current_checksum(),
                migration.pinned_checksum,
                "migration {} ({}) SQL changed without updating its pinned checksum; \
                 applied ledgers will refuse this build",
                migration.version,
                migration.name
            );
        }
    }

    #[test]
    fn the_advisory_lock_key_is_stable_and_positive() {
        // The value is pinned so a build change cannot silently split
        // migrators of different versions onto different lock keys.
        let digest = Sha256::digest(b"greengateway.schema-migrations");
        let mut expected = [0_u8; 8];
        expected.copy_from_slice(&digest[..8]);
        expected[0] &= 0x7f;
        assert_eq!(*MIGRATION_LOCK_KEY, i64::from_be_bytes(expected));
        assert!(*MIGRATION_LOCK_KEY > 0, "must fit a positive bigint");
    }

    fn synthetic_manifest() -> Vec<Migration> {
        (1..=3)
            .map(|version| {
                let sql: &'static str =
                    Box::leak(format!("-- synthetic v{version}").into_boxed_str());
                Migration::new(version, "synthetic", sql)
                    .finalize()
                    .with_pinned_checksum("")
            })
            .collect()
    }

    fn ledger_for(manifest: &[Migration], up_to: usize, salt: &str) -> Vec<(i64, String)> {
        manifest[..up_to]
            .iter()
            .map(|migration| {
                (
                    migration.version,
                    if salt.is_empty() {
                        migration.current_checksum().to_owned()
                    } else {
                        hex_checksum(salt)
                    },
                )
            })
            .collect()
    }

    #[test]
    fn the_shipped_contract_has_no_unproved_overlap() {
        assert_eq!(
            MANIFEST.len(),
            39,
            "review the compatibility contract when adding SQL"
        );
        assert_eq!(BINARY_SCHEMA_COMPATIBILITY.read, (39, 39));
        assert_eq!(BINARY_SCHEMA_COMPATIBILITY.write, (39, 39));
        assert_eq!(schema_version_range(), (39, 39));
        assert!(
            BINARY_SCHEMA_COMPATIBILITY.approved_extensions.is_empty(),
            "this build approves no migration above its manifest"
        );
        // Readiness samples the manifest and one row more.
        assert_eq!(runtime_ledger_row_limit(), 40);
        assert_eq!(
            validate_runtime_ledger(&ledger_for(&MANIFEST, MANIFEST.len(), "")),
            Ok(SchemaStatus::Current)
        );
        // The next migration is refused whatever it is: nothing prepared this
        // build for one.
        let mut beyond = ledger_for(&MANIFEST, MANIFEST.len(), "");
        beyond.push((39, hex_checksum("-- migration 39")));
        assert_eq!(
            validate_runtime_ledger(&beyond),
            Err(LedgerProblem::UnknownVersion)
        );

        // Every populated ledger prefix requires migration, including schema
        // 24 and 25 from the separately qualified rolling upgrade.
        for behind in 1..MANIFEST.len() {
            assert_eq!(
                validate_runtime_ledger(&ledger_for(&MANIFEST, MANIFEST.len() - behind, "")),
                Ok(SchemaStatus::NeedsUpgrade {
                    applied: MANIFEST.len() - behind,
                    missing: behind
                }),
                "{behind} behind"
            );
        }
    }

    /// The step from 24 to 25 rolls only because migration 25's prepared
    /// release approved it by its exact checksum before any build applied
    /// it. The bytes this manifest executes must be exactly those: the
    /// checksum the prepared release carries is what this build's migrator
    /// records in the ledger, and any other checksum at 25 makes every
    /// prepared replica `schema_incompatible` the moment it commits.
    #[test]
    fn migration_twenty_five_is_the_extension_its_prepared_release_approved() {
        assert_eq!(
            ROLLING_MIGRATIONS
                .iter()
                .map(|approved| approved.version)
                .collect::<Vec<_>>(),
            vec![25],
            "migration 25 is the one migration a prepared release approved"
        );
        for approved in ROLLING_MIGRATIONS {
            let migration = MANIFEST
                .iter()
                .find(|migration| migration.version == approved.version)
                .unwrap_or_else(|| panic!("migration {} is in the manifest", approved.version));
            assert_eq!(migration.name, "catalog_change_evidence_actor_metadata");
            assert_eq!(
                (migration.current_checksum(), migration.pinned_checksum),
                (approved.checksum, approved.checksum),
                "migration {} ({}) is not the SQL its prepared release approved; that \
                 release would refuse the ledger this build writes",
                migration.version,
                migration.name
            );
            assert!(
                !migration.sql.contains('\r'),
                "migration SQL is checked out byte for byte (.gitattributes)"
            );
            // Applying it is the step from the schema before it, where the
            // prepared release's manifest ended. The row this build's migrator
            // records is the approved one; any other bytes at that version
            // are a changed checksum, not a new migration.
            let status = |applied: usize| {
                if applied == MANIFEST.len() {
                    SchemaStatus::Current
                } else {
                    SchemaStatus::NeedsUpgrade {
                        applied,
                        missing: MANIFEST.len() - applied,
                    }
                }
            };
            let before = usize::try_from(approved.version - 1).expect("a small version");
            let mut ledger = ledger_for(&MANIFEST, before, "");
            assert_eq!(validate_ledger(&ledger, &MANIFEST), Ok(status(before)));
            ledger.push((approved.version, approved.checksum.to_owned()));
            assert_eq!(validate_ledger(&ledger, &MANIFEST), Ok(status(before + 1)));
            ledger[before].1 = hex_checksum("-- another migration at this version");
            assert_eq!(
                validate_ledger(&ledger, &MANIFEST),
                Err(LedgerProblem::ChecksumMismatch)
            );
        }
    }

    /// Each approved extension pins the exact bytes checked in for it, numbers
    /// the next migration after the manifest without a gap, and is SQL no
    /// manifest entry carries. The successor moves the same file into its
    /// manifest, so the approved checksum is what its ledger row will record.
    /// This build approves none, so its contract ends where its manifest does.
    #[test]
    fn the_approved_extension_is_the_reviewed_sql() {
        let extensions = BINARY_SCHEMA_COMPATIBILITY.approved_extensions;
        assert_eq!(extensions.len(), APPROVED_EXTENSION_SOURCES.len());
        let mut next = MANIFEST.last().map_or(1, |migration| migration.version + 1);
        for (extension, source) in extensions.iter().zip(APPROVED_EXTENSION_SOURCES) {
            assert_eq!(
                (extension.version, source.version),
                (next, next),
                "approved extensions continue the manifest without a gap"
            );
            assert_eq!(
                hex_checksum(source.sql),
                extension.checksum,
                "migration {} ({}) changed after its checksum was approved; the approved \
                 bytes are immutable",
                source.version,
                source.name
            );
            assert!(
                !source.sql.contains('\r'),
                "migration SQL is checked out byte for byte (.gitattributes)"
            );
            assert!(
                MANIFEST
                    .iter()
                    .all(|migration| migration.name != source.name
                        && migration.current_checksum() != extension.checksum),
                "an approved extension is not executable SQL of this build"
            );
            next += 1;
        }
        assert_eq!(
            i64::from(BINARY_SCHEMA_COMPATIBILITY.serving_range().1),
            next - 1,
            "the contract reaches exactly the last approved extension, or the end of the \
             manifest when there is none"
        );
    }

    /// The published support matrix (`docs/deployment/upgrade-support-matrix.json`,
    /// issue #426 PR 4) describes this binary: its read/write contracts, its
    /// manifest, its document format, what it advertises and every operation
    /// it gates, plus one step per schema point the deployment guide
    /// documents, ending at this binary's manifest (coordinated, or rolling
    /// where a prepared release approved the migration first), then one
    /// prepared step per approved extension, ending at the highest schema it
    /// serves. A migration, an extension, a capability or
    /// a gated operation that leaves the published matrix behind fails here,
    /// in the pull request that adds it, and so does one that leaves behind
    /// the sentences of the deployment guide and the HA state model naming
    /// this binary's schema point and how its own step is taken. The pinned
    /// qualified pair is checked against its evidence by
    /// `scripts/upgrade_pair_evidence.py`.
    #[test]
    fn the_published_upgrade_matrix_describes_this_binary() {
        use crate::storage::compatibility::{
            Activation, Backfill, BINARY_CAPABILITIES, OPERATION_REQUIREMENTS,
        };
        use serde_json::{json, Value};

        let matrix: Value = serde_json::from_str(include_str!(
            "../../../docs/deployment/upgrade-support-matrix.json"
        ))
        .expect("the published support matrix is JSON");
        // The steps before the newest two live on a page of their own.
        let guide = [
            include_str!("../../../docs/deployment/postgres.md"),
            include_str!("../../../docs/deployment/postgres-past-upgrades.md"),
        ]
        .join("\n")
        .replace("\r\n", "\n");
        let published = &matrix["this_build"];
        let contract = &BINARY_SCHEMA_COMPATIBILITY;
        let stale = "docs/deployment/upgrade-support-matrix.json no longer describes this binary; \
                     update this_build and the deployment guide's upgrade matrix together";

        assert_eq!(matrix["schema"], 1);
        assert_eq!(
            published["manifest_versions"],
            json!(MANIFEST.len()),
            "{stale}"
        );
        assert_eq!(
            published["read"],
            json!([contract.read.0, contract.read.1]),
            "{stale}"
        );
        assert_eq!(
            published["write"],
            json!([contract.write.0, contract.write.1]),
            "{stale}"
        );
        let extensions: Vec<Value> = contract
            .approved_extensions
            .iter()
            .map(
                |extension| json!({ "version": extension.version, "checksum": extension.checksum }),
            )
            .collect();
        assert_eq!(
            published["approved_extensions"],
            Value::Array(extensions),
            "{stale}"
        );
        let document = crate::cluster_membership::DOCUMENT_VERSION_RANGE;
        assert_eq!(
            published["document_format"],
            json!([document.0, document.1]),
            "{stale}"
        );
        let capabilities: Vec<&str> = BINARY_CAPABILITIES
            .iter()
            .map(|capability| capability.as_str())
            .collect();
        assert_eq!(published["capabilities"], json!(capabilities), "{stale}");
        let operations: Vec<Value> = OPERATION_REQUIREMENTS
            .iter()
            .map(|requirement| {
                json!({
                    "operation": requirement.operation,
                    "capability": requirement.capability.as_str(),
                    "minimum_schema": requirement.minimum_schema,
                    "document_format": requirement.document_format,
                    "backfill": match requirement.backfill {
                        Backfill::NotRequired => Value::Null,
                        Backfill::Required { name } => json!(name),
                    },
                    "activation": match requirement.activation {
                        Activation::LiveMembers => "live_members",
                        Activation::DurableFence => "durable_fence",
                    },
                })
            })
            .collect();
        assert_eq!(published["operations"], Value::Array(operations), "{stale}");

        // Every schema step up to this binary's manifest is a coordinated
        // drain, migrate, restart, except a step to a migration a prepared
        // release approved first (`ROLLING_MIGRATIONS`): that one rolls, and
        // pins the checksum both builds agree on. Either way the guide must
        // say how to perform it. A rolling step names its qualified pair once
        // one is pinned and published, and that pair must be published across
        // exactly this step. Each approved extension follows as a prepared
        // step: this build serves that schema without being able to apply
        // it, the step pins the descriptor's checksum, and the guide says
        // what a prepared deployment does there.
        let steps = matrix["schema_steps"]
            .as_array()
            .expect("the matrix lists its schema steps");
        let mut expected_from = steps
            .first()
            .and_then(|step| step["from"].as_i64())
            .expect("the matrix lists at least one schema step");
        let manifest_versions = i64::try_from(MANIFEST.len()).expect("the manifest is short");
        for step in steps {
            let (from, to) = (step["from"].as_i64(), step["to"].as_i64());
            assert_eq!(
                (from, to),
                (Some(expected_from), Some(expected_from + 1)),
                "schema steps are contiguous, one migration each: {step}"
            );
            let version = expected_from + 1;
            if let Some(migration) = MANIFEST
                .iter()
                .find(|migration| migration.version == version)
            {
                assert_eq!(step["migration"], json!(migration.name), "{step}");
                let rolling = ROLLING_MIGRATIONS
                    .iter()
                    .find(|approved| approved.version == version);
                let heading = if let Some(approved) = rolling {
                    assert_eq!(step["procedure"], "rolling", "{step}");
                    assert_eq!(step["checksum"], json!(approved.checksum), "{step}");
                    assert_eq!(
                        step["checksum"],
                        json!(migration.current_checksum()),
                        "{step}"
                    );
                    let pair = &step["qualified_pair"];
                    if !pair.is_null() {
                        let published: Vec<&Value> = matrix["qualified_pairs"]
                            .as_array()
                            .expect("the matrix lists its qualified pairs")
                            .iter()
                            .filter(|entry| {
                                entry["prepared"] == pair["prepared"]
                                    && entry["successor"] == pair["successor"]
                            })
                            .collect();
                        assert_eq!(
                            published.len(),
                            1,
                            "a rolling step names exactly one published qualified pair: {step}"
                        );
                        assert_eq!(
                            published[0]["schema_step"],
                            json!({
                                "from": expected_from,
                                "to": version,
                                "migration": migration.name,
                                "checksum": approved.checksum,
                            }),
                            "the qualified pair a rolling step names was qualified across it"
                        );
                    }
                    format!("\n### Rolling upgrade: schema {expected_from} to {version}\n")
                } else {
                    assert_eq!(step["procedure"], "coordinated", "{step}");
                    format!("\n### Coordinated upgrade: schema {expected_from} to {version}\n")
                };
                assert!(
                    guide.contains(&heading),
                    "docs/deployment/postgres.md must document the upgrade the matrix \
                     publishes: {heading:?}"
                );
            } else {
                let position = usize::try_from(version - manifest_versions - 1)
                    .expect("a step beyond the manifest follows it");
                let (Some(extension), Some(source)) = (
                    contract.approved_extensions.get(position),
                    APPROVED_EXTENSION_SOURCES.get(position),
                ) else {
                    panic!(
                        "the matrix names schema {version}, which is neither in the manifest \
                         nor an approved extension"
                    );
                };
                assert_eq!(extension.version, version, "{step}");
                assert_eq!(step["migration"], json!(source.name), "{step}");
                assert_eq!(step["procedure"], "prepared", "{step}");
                assert_eq!(step["checksum"], json!(extension.checksum), "{step}");
                assert_eq!(
                    step["qualified_pair"],
                    Value::Null,
                    "a pair is qualified across a step only once its successor applies the \
                     migration, and the step is then rolling: {step}"
                );
                let heading =
                    format!("\n### Prepared extension: schema {expected_from} to {version}\n");
                assert!(
                    guide.contains(&heading),
                    "docs/deployment/postgres.md must document the prepared extension the \
                     matrix publishes: {heading:?}"
                );
            }
            expected_from = version;
        }
        assert_eq!(
            Some(expected_from),
            Some(i64::from(contract.serving_range().1)),
            "the matrix's schema steps must reach this binary's highest served schema: a \
             coordinated or rolling step for every migration, with its section in the \
             deployment guide, then a prepared step for every approved extension"
        );

        // The prose naming this binary's schema point moves with it, in both
        // documents: migration 26 once left them saying schema 25 and pointing
        // this release at the step from 24 to 25 (#426).
        let (low, high) = contract.serving_range();
        assert!(
            contract.read == contract.write
                && low == high
                && contract.approved_extensions.is_empty(),
            "the sentences below state a single-point contract; a prepared build serves a \
             range, so state its contract in both documents and pin those sentences here"
        );
        let last = steps
            .last()
            .expect("the matrix lists at least one schema step");
        let own_step = format!(
            "this release's step from {} to {} is {}",
            last["from"],
            last["to"],
            last["procedure"]
                .as_str()
                .expect("every schema step names its procedure")
        );
        let guide_text = guide.to_lowercase();
        let architecture = include_str!("../../../docs/architecture/ha-state-model.md")
            .replace("\r\n", "\n")
            .to_lowercase();
        for (path, document, sentence) in [
            (
                "docs/deployment/postgres.md",
                &guide_text,
                format!(
                    "the shipped contracts each cover exactly schema {high}, where this \
                     build's manifest ends"
                ),
            ),
            (
                "docs/deployment/postgres.md",
                &guide_text,
                format!("currently `({low}, {high})`"),
            ),
            ("docs/deployment/postgres.md", &guide_text, own_step.clone()),
            (
                "docs/architecture/ha-state-model.md",
                &architecture,
                format!(
                    "the shipped read and write contracts each cover exactly schema {high}, \
                     which this build's manifest ends at"
                ),
            ),
            (
                "docs/architecture/ha-state-model.md",
                &architecture,
                format!("both bounds are exactly {high}, where the manifest ends"),
            ),
            (
                "docs/architecture/ha-state-model.md",
                &architecture,
                own_step,
            ),
        ] {
            assert!(
                document.contains(&sentence),
                "{path} must state this binary's schema point and its own step: {sentence:?}"
            );
        }
        assert!(
            guide.contains("\n## Upgrading a cluster\n"),
            "the deployment guide carries the procedure the matrix names"
        );
    }

    fn prepared_fixture() -> SchemaCompatibility {
        let checksum: &'static str =
            Box::leak(hex_checksum("-- approved additive fixture").into_boxed_str());
        SchemaCompatibility {
            read: (3, 4),
            write: (3, 4),
            approved_extensions: Box::leak(
                vec![ApprovedExtension {
                    version: 4,
                    checksum,
                }]
                .into_boxed_slice(),
            ),
        }
    }

    #[test]
    fn a_prepared_reader_recognizes_only_the_exact_compiled_extension() {
        let manifest = synthetic_manifest();
        let contract = prepared_fixture();
        let mut applied = ledger_for(&manifest, 3, "");
        applied.push((4, contract.approved_extensions[0].checksum.to_owned()));
        assert_eq!(
            validate_runtime_contract(&applied, &manifest, &contract),
            Ok(SchemaStatus::Current)
        );
        // Recognition grants serving compatibility, never executable SQL to
        // the prepared migrator. It cannot apply or manage its successor.
        assert_eq!(
            validate_ledger(&applied, &manifest),
            Err(LedgerProblem::UnknownVersion)
        );
        applied[3].1 = hex_checksum("-- different extension");
        assert_eq!(
            validate_runtime_contract(&applied, &manifest, &contract),
            Err(LedgerProblem::ChecksumMismatch)
        );
    }

    #[test]
    fn wider_bounds_do_not_authorize_unknown_history_or_ledger_gaps() {
        let manifest = synthetic_manifest();
        let mut contract = prepared_fixture();
        let mut applied = ledger_for(&manifest, 3, "");
        applied.push((4, contract.approved_extensions[0].checksum.to_owned()));
        contract.approved_extensions = &[];
        assert_eq!(
            validate_runtime_contract(&applied, &manifest, &contract),
            Err(LedgerProblem::UnknownVersion)
        );
        let contract = prepared_fixture();
        applied.remove(1);
        assert_eq!(
            validate_runtime_contract(&applied, &manifest, &contract),
            Err(LedgerProblem::NotAPrefix)
        );
    }

    #[test]
    fn recognized_history_must_satisfy_both_read_and_write_contracts() {
        let manifest = synthetic_manifest();
        let mut contract = prepared_fixture();
        let mut applied = ledger_for(&manifest, 3, "");
        applied.push((4, contract.approved_extensions[0].checksum.to_owned()));
        contract.write = (3, 3);
        assert_eq!(contract.serving_range(), (3, 3));
        assert_eq!(
            validate_runtime_contract(&applied, &manifest, &contract),
            Err(LedgerProblem::ReadWriteIncompatible)
        );
        contract.read = (3, 3);
        contract.write = (3, 4);
        assert_eq!(
            validate_runtime_contract(&applied, &manifest, &contract),
            Err(LedgerProblem::ReadWriteIncompatible)
        );
    }

    #[test]
    fn an_approved_extension_cannot_skip_a_migration_number() {
        let manifest = synthetic_manifest();
        let checksum: &'static str =
            Box::leak(hex_checksum("-- gapped extension fixture").into_boxed_str());
        let contract = SchemaCompatibility {
            read: (3, 5),
            write: (3, 5),
            approved_extensions: Box::leak(
                vec![ApprovedExtension {
                    version: 5,
                    checksum,
                }]
                .into_boxed_slice(),
            ),
        };
        let mut applied = ledger_for(&manifest, 3, "");
        applied.push((5, checksum.to_owned()));
        assert_eq!(
            validate_runtime_contract(&applied, &manifest, &contract),
            Err(LedgerProblem::NotAPrefix)
        );
    }

    #[test]
    fn an_empty_ledger_needs_upgrade() {
        let manifest = synthetic_manifest();
        assert_eq!(
            validate_ledger(&[], &manifest),
            Ok(SchemaStatus::NeedsUpgrade {
                applied: 0,
                missing: 3
            })
        );
    }

    #[test]
    fn a_full_matching_ledger_is_current() {
        let manifest = synthetic_manifest();
        let applied = ledger_for(&manifest, 3, "");
        assert_eq!(
            validate_ledger(&applied, &manifest),
            Ok(SchemaStatus::Current)
        );
    }

    #[test]
    fn a_valid_partial_ledger_needs_upgrade() {
        let manifest = synthetic_manifest();
        let applied = ledger_for(&manifest, 2, "");
        assert_eq!(
            validate_ledger(&applied, &manifest),
            Ok(SchemaStatus::NeedsUpgrade {
                applied: 2,
                missing: 1
            })
        );
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let manifest = synthetic_manifest();
        let mut applied = ledger_for(&manifest, 3, "");
        applied.push((99, hex_checksum("future")));
        assert_eq!(
            validate_ledger(&applied, &manifest),
            Err(LedgerProblem::UnknownVersion)
        );
    }

    #[test]
    fn a_checksum_mismatch_is_refused() {
        let manifest = synthetic_manifest();
        let applied = ledger_for(&manifest, 3, "edited-sql");
        assert_eq!(
            validate_ledger(&applied, &manifest),
            Err(LedgerProblem::ChecksumMismatch)
        );
    }

    #[test]
    fn a_gap_or_reorder_is_refused() {
        let manifest = synthetic_manifest();
        // A deleted middle row: known versions, wrong coverage order.
        let gapped = vec![
            (
                manifest[0].version,
                manifest[0].current_checksum().to_owned(),
            ),
            (
                manifest[2].version,
                manifest[2].current_checksum().to_owned(),
            ),
        ];
        assert_eq!(
            validate_ledger(&gapped, &manifest),
            Err(LedgerProblem::NotAPrefix)
        );
        // A reorder: version 2 appears where 1 belongs.
        let reordered = vec![
            (
                manifest[1].version,
                manifest[1].current_checksum().to_owned(),
            ),
            (
                manifest[0].version,
                manifest[0].current_checksum().to_owned(),
            ),
        ];
        assert_eq!(
            validate_ledger(&reordered, &manifest),
            Err(LedgerProblem::NotAPrefix)
        );
    }

    #[test]
    fn ledger_rows_beyond_the_manifest_are_unknown() {
        let manifest = synthetic_manifest();
        let mut applied = ledger_for(&manifest, 3, "");
        applied.push((4, manifest[2].current_checksum().to_owned()));
        assert_eq!(
            validate_ledger(&applied, &manifest),
            Err(LedgerProblem::UnknownVersion)
        );
    }

    #[test]
    fn cli_arguments_are_parsed_or_refused() {
        fn parse(args: &[&str]) -> Result<Option<bool>, MigrateError> {
            parse_migrate_command(args.iter().map(OsString::from))
        }

        assert_eq!(parse(&[]), Ok(None));
        assert_eq!(parse(&["serve"]), Ok(None));
        assert_eq!(parse(&["migrate", "check"]), Ok(Some(true)));
        assert_eq!(parse(&["migrate", "up"]), Ok(Some(false)));
        assert_eq!(parse(&["migrate"]), Err(MigrateError::InvalidArguments));
        assert_eq!(
            parse(&["migrate", "down"]),
            Err(MigrateError::InvalidArguments)
        );
        assert_eq!(
            parse(&["migrate", "check", "extra"]),
            Err(MigrateError::InvalidArguments)
        );
    }

    #[test]
    fn error_displays_carry_no_sql_or_identifiers() {
        for rendered in [
            MigrateError::LedgerInvalid(LedgerProblem::ChecksumMismatch).to_string(),
            MigrateError::ApplyFailed.to_string(),
            MigrateError::ModeNotSelected.to_string(),
        ] {
            assert!(!rendered.contains("SELECT"), "{rendered}");
            assert!(!rendered.contains("INSERT"), "{rendered}");
        }
    }

    // --- real-database tests -------------------------------------------------
    //
    // Gated on the shared test-harness locator (`postgres::test_support`): a
    // file naming a DSN a disposable database answers (CI sets it; a checkout
    // without a database skips instead of failing), reached under the
    // harness's TLS policy. The tests share that one database, so a module
    // mutex serializes them and each starts by dropping the gateway schema
    // for a clean slate.

    use tokio::sync::Mutex;

    use super::super::postgres::test_support;

    /// Serializes the real-database tests: they share one disposable
    /// database and each starts by resetting its schema. Async-aware
    /// because every step under it awaits.
    static REAL_DATABASE: Mutex<()> = Mutex::const_new(());

    fn real_dsn() -> Option<String> {
        test_support::locator()
    }

    fn no_ddl_dsn() -> Option<String> {
        let key = "GATEWAY_TEST_POSTGRES_NODDL_URL_FILE".to_owned();
        let file = std::env::var(&key).ok()?;
        if file.trim().is_empty() {
            return None;
        }
        let contents = std::fs::read_to_string(file).ok()?;
        let trimmed = contents.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    fn test_settings() -> DatabaseSettings {
        test_support::test_settings()
    }

    /// A DSN file the bounded reader accepts, plus a guard keeping the
    /// scratch directory alive (and cleaning it up) for the test's length.
    struct DsnFile {
        path: String,
        directory: std::path::PathBuf,
    }

    impl Drop for DsnFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    fn write_dsn_file(dsn: &str) -> DsnFile {
        let directory = std::env::temp_dir().join(format!(
            "greengateway-migration-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&directory).expect("temp directory should create");
        let path = directory.join("database-url");
        std::fs::write(&path, format!("{dsn}\n")).expect("DSN file should write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("DSN permissions should set");
        }
        DsnFile {
            path: path.display().to_string(),
            directory,
        }
    }

    /// Unwrap a startup result that must be a failure, distinguishing
    /// "served anyway" (the dangerous outcome) from "ran standalone".
    fn expect_startup_failure(
        result: Result<
            Option<super::super::postgres::PostgresFoundation>,
            super::super::postgres::PostgresFoundationError,
        >,
    ) -> super::super::postgres::PostgresFoundationError {
        match result {
            Err(error) => error,
            Ok(Some(_)) => panic!("startup should have failed, but the gateway served"),
            Ok(None) => panic!("cluster mode was selected; a standalone no-op is wrong here"),
        }
    }

    #[tokio::test]
    async fn startup_refuses_an_unmigrated_schema_and_auto_migrate_serves() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);

        // Validate-only (the production posture) on an unmigrated database:
        // startup fails naming the migration job.
        let mut strict = migration_config(&dsn_file);
        strict.database.auto_migrate = false;
        let foundation = establish(&strict).await;
        clean_database(foundation.pool()).await;
        let error = expect_startup_failure(
            super::super::postgres::PostgresFoundation::start_if_selected(&strict).await,
        );
        assert!(
            error.to_string().contains("migrate up"),
            "the failure must name the remedy: {error}"
        );
        assert!(
            error.to_string().contains("DATABASE_AUTO_MIGRATE"),
            "the failure must name the development opt-in: {error}"
        );

        // Development auto-migration brings the same database up and serves.
        let mut dev = migration_config(&dsn_file);
        dev.database.auto_migrate = true;
        let started = super::super::postgres::PostgresFoundation::start_if_selected(&dev)
            .await
            .expect("auto-migrating startup should succeed")
            .expect("cluster mode was selected");
        let _ = started;
    }

    #[tokio::test]
    async fn startup_refuses_a_tampered_schema_even_with_auto_migrate() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let mut config = migration_config(&dsn_file);
        config.database.auto_migrate = true;
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("setup migrate up");
        let client = foundation.pool().get().await.expect("checkout");
        client
            .execute(&format!("UPDATE {LEDGER_TABLE} SET checksum = '0'"), &[])
            .await
            .expect("tamper");

        let error = expect_startup_failure(
            super::super::postgres::PostgresFoundation::start_if_selected(&config).await,
        );
        assert!(
            error.to_string().contains("checksum"),
            "the failure must name the tamper class: {error}"
        );
    }

    fn migration_config(guard: &DsnFile) -> crate::config::Config {
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-migration-tests".to_owned());
        config.database.url_file = Some(guard.path.clone());
        // Verified TLS when the run names a CA bundle, otherwise the
        // loopback-dev shape of a plaintext test database; verify mode
        // would (correctly) refuse that one.
        test_support::use_test_tls(&mut config.database);
        config
    }

    async fn establish(
        config: &crate::config::Config,
    ) -> super::super::postgres::PostgresFoundation {
        super::super::postgres::PostgresFoundation::establish(config)
            .await
            .expect("the test database should establish")
    }

    /// A refused file is not an unreachable database: the message names the
    /// setting and the reason, never the path.
    #[tokio::test]
    async fn migrate_says_which_database_file_it_refused() {
        let mut config = crate::config::Config::test_defaults();
        config.state_backend = crate::config::StateBackend::Postgres;
        config.deployment_id = Some("deploy-migration-tests".to_owned());
        config.database.url_file = Some("/canary-directory/database-url".to_owned());
        let error = super::execute(&config, true)
            .await
            .expect_err("the file does not exist");
        let message = error.to_string();
        assert!(
            message.starts_with("DATABASE_URL_FILE could not be read: "),
            "{message}"
        );
        assert!(!message.contains("canary"), "{message}");
    }

    async fn clean_database(pool: &deadpool_postgres::Pool) {
        pool.get()
            .await
            .expect("cleanup connection should check out")
            .batch_execute("DROP SCHEMA IF EXISTS greengateway CASCADE")
            .await
            .expect("cleanup should drop the gateway schema");
    }

    #[tokio::test]
    async fn readiness_rechecks_checksums_and_gaps_after_successful_startup() {
        use crate::ha_status::{
            AuthorityObservation, PostgresReadinessAuthority, ReadinessAuthority,
        };

        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("migrate fixture");
        assert_eq!(
            read_and_validate_runtime(foundation.pool()).await,
            Ok(SchemaStatus::Current)
        );

        // The schema this binary migrates to: where its manifest ends.
        let current = i32::try_from(MANIFEST.len()).expect("a small manifest");
        let authority = PostgresReadinessAuthority::new(foundation.pool().clone());
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::Writable {
                schema_version: current
            }
        );
        let client = foundation.pool().get().await.expect("fixture client");
        client
            .execute(
                "UPDATE greengateway.schema_migrations SET checksum = $1 WHERE version = 1",
                &[&format!("{}suffix", MANIFEST[0].current_checksum())],
            )
            .await
            .expect("change fixture checksum without changing extent");
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::IncompatibleSchema {
                schema_version: current
            }
        );
        client
            .execute(
                "UPDATE greengateway.schema_migrations SET checksum = $1 WHERE version = 1",
                &[&MANIFEST[0].current_checksum()],
            )
            .await
            .expect("restore fixture checksum");
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::Writable {
                schema_version: current
            }
        );
        client
            .execute(
                "DELETE FROM greengateway.schema_migrations WHERE version = 1",
                &[],
            )
            .await
            .expect("remove a fixture history row");
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::IncompatibleSchema {
                schema_version: current
            }
        );
        drop(client);
        clean_database(foundation.pool()).await;
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::IncompatibleSchema { schema_version: 0 }
        );
    }

    #[tokio::test]
    async fn up_bootstraps_applies_and_is_idempotent() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;

        let applied = apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("migrate up should bootstrap and apply");
        assert_eq!(
            applied,
            MigrateOutput::Applied {
                applied: MANIFEST.len()
            }
        );

        // A second run finds nothing to do and changes nothing.
        let again = apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("second migrate up should succeed");
        assert!(matches!(again, MigrateOutput::UpToDate { .. }));

        let status = read_and_validate(foundation.pool())
            .await
            .expect("check should validate the applied ledger");
        assert_eq!(status, SchemaStatus::Current);

        // Exactly one ledger row per manifest entry, in order.
        let client = foundation.pool().get().await.expect("checkout");
        let rows = client
            .query(
                &format!("SELECT version FROM {LEDGER_TABLE} ORDER BY version"),
                &[],
            )
            .await
            .expect("ledger rows should read");
        assert_eq!(rows.len(), MANIFEST.len());
        for (index, row) in rows.iter().enumerate() {
            assert_eq!(row.get::<_, i64>(0), MANIFEST[index].version);
        }
    }

    #[tokio::test]
    async fn migrations_twelve_through_sixteen_preserve_existing_connection_state() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        // Stop at the v11 shape by version, not by distance from the end of
        // the manifest, so appending a migration cannot quietly move the
        // starting point past the additional-header migration under test.
        let through_v11 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 11)
            .count();
        for migration in &MANIFEST[..through_v11] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("pre-additional-header migrations should apply");
        }
        let connection_id = uuid::Uuid::new_v4().to_string();
        let timestamp = "2026-09-03T00:00:00Z";
        client
            .execute(
                r#"
                INSERT INTO greengateway.connection_records (
                    id, schema_version, source, spec_json, connection_revision,
                    credential_revision, tls_revision, discovery_revision,
                    status_revision, created_at, updated_at
                ) VALUES ($1::text::uuid, 'v0', 'managed', '{}', 1, 1, 0, 0, 0, $2, $2)
                "#,
                &[&connection_id, &timestamp],
            )
            .await
            .expect("pre-migration Connection should insert");
        client
            .execute(
                r#"
                INSERT INTO greengateway.connection_credential_bindings (
                    connection_id, purpose, secret_id, binding_version, updated_at
                ) VALUES ($1::text::uuid, 'http_authentication', 'primary-secret', 1, $2)
                "#,
                &[&connection_id, &timestamp],
            )
            .await
            .expect("pre-migration binding should insert");
        drop(client);

        let applied = apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("additional-header and later migrations should apply");
        assert_eq!(
            applied,
            MigrateOutput::Applied {
                applied: MANIFEST.len() - through_v11
            }
        );

        let client = foundation
            .pool()
            .get()
            .await
            .expect("verification checkout");
        let existing = client
            .query_one(
                r#"
                SELECT purpose, header_name, secret_id, binding_version, updated_at
                FROM greengateway.connection_credential_bindings
                WHERE connection_id = $1::text::uuid
                "#,
                &[&connection_id],
            )
            .await
            .expect("migrated binding should read");
        assert_eq!(existing.get::<_, String>(0), "http_authentication");
        assert_eq!(existing.get::<_, String>(1), "");
        assert_eq!(existing.get::<_, String>(2), "primary-secret");
        assert_eq!(existing.get::<_, i64>(3), 1);
        assert_eq!(existing.get::<_, String>(4), timestamp);

        for (name, secret) in [
            ("cf-access-client-id", "access-client-id"),
            ("cf-access-client-secret", "access-client-secret"),
        ] {
            client
                .execute(
                    r#"
                    INSERT INTO greengateway.connection_credential_bindings (
                        connection_id, purpose, header_name, secret_id,
                        binding_version, updated_at
                    ) VALUES ($1::text::uuid, 'additional_header', $2, $3, 2, $4)
                    "#,
                    &[&connection_id, &name, &secret, &timestamp],
                )
                .await
                .expect("distinct additional-header binding should insert");
        }
        assert_eq!(
            client
                .query_one(
                    "SELECT COUNT(*) FROM greengateway.connection_credential_bindings WHERE connection_id = $1::text::uuid",
                    &[&connection_id],
                )
                .await
                .expect("binding count should read")
                .get::<_, i64>(0),
            3
        );
        drop(client);
        clean_database(foundation.pool()).await;

        apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("fixture schema should migrate initially");

        let store = crate::connections::pg_store::PostgresConnectionStore::new(
            foundation.pool().clone(),
            crate::connections::model::MAX_CONNECTIONS,
        )
        .expect("fixture store");
        let write: crate::connections::model::ConnectionWrite =
            serde_json::from_value(serde_json::json!({
                "display_name": "Pre-overlay API",
                "enabled": false,
                "kind": "http_api",
                "endpoint": {
                    "base_url": "https://migration.example.test",
                    "base_path": "/v1"
                },
                "authentication": {
                    "type": "static_bearer",
                    "secret_id": "migration-token"
                },
                "tls": {},
                "discovery": {
                    "type": "managed_openapi",
                    "path": "/openapi.json",
                    "use_connection_authentication": true
                }
            }))
            .expect("fixture Connection should decode");
        let record = store
            .create(
                write,
                &crate::auth::change_actor::ChangeActor::for_test("migration-fixture"),
                None,
            )
            .await
            .expect("fixture Connection should create");
        let spec = r#"{"openapi":"3.1.0"}"#;
        let digest = hex::encode(Sha256::digest(spec.as_bytes()));
        store
            .replace_openapi_catalog(
                &record.id,
                &record.etag(),
                0,
                0,
                spec,
                &digest,
                &[crate::connections::store::StoredOpenApiCatalogEntry {
                    tool_name: "pre_overlay_tool".to_owned(),
                    operation_id: Some("preOverlayTool".to_owned()),
                    selected_scheme_names: Vec::new(),
                    definition: serde_json::json!({
                        "name": "pre_overlay_tool",
                        "description": "Existing catalog entry.",
                        "input_json_schema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        },
                        "upstream": {
                            "method": "GET",
                            "path_template": "/v1/existing",
                            "body": { "mode": "whole_args_json" }
                        }
                    }),
                }],
                &crate::auth::change_actor::ChangeActor::for_test("migration-fixture"),
            )
            .await
            .expect("fixture catalog should publish");
        drop(store);

        // Reconstruct the exact v12 shape while retaining populated v12
        // rows, then let migrations 13 onward run. Each later migration's
        // DDL is undone explicitly, so appending one fails here until its
        // reconstruction is added.
        foundation
            .pool()
            .get()
            .await
            .expect("v11 fixture checkout")
            .batch_execute(&format!(
                "DROP TABLE greengateway.connection_enum_source_values; \
                 DROP TABLE greengateway.connection_openapi_overlays; \
                 ALTER TABLE greengateway.connection_openapi_catalogs \
                     DROP COLUMN overlay_revision; \
                 ALTER TABLE greengateway.connection_mcp_catalog_entries \
                     DROP COLUMN annotations_json, DROP COLUMN title; \
                 DROP TABLE greengateway.connection_change_evidence; \
                 ALTER TABLE greengateway.cluster_members DROP COLUMN capabilities; \
                 DROP TABLE greengateway.service_token_change_evidence; \
                 DROP TABLE greengateway.jwt_revocation_evidence; \
                 DROP TABLE greengateway.admin_session_evidence; \
                 DROP TABLE greengateway.admin_sessions; \
                 DROP TABLE greengateway.admin_session_logins; \
                 DROP TABLE greengateway.contract_fence; \
                 DROP TABLE greengateway.schema_backfills; \
                 DROP FUNCTION greengateway.contract_fence_moves_forward(); \
                 DROP TABLE greengateway.authority_event_cursors; \
                 DROP TABLE greengateway.authority_event_journal; \
                 DROP TABLE greengateway.authority_event_state; \
                 DROP TABLE greengateway.policy_drafts; \
                 DROP TABLE greengateway.document_change_evidence; \
                 DROP TABLE greengateway.catalog_change_evidence; \
                 DROP TABLE greengateway.policy_test_suite_active; \
                 DROP TABLE greengateway.policy_test_suite_versions; \
                 DROP TABLE greengateway.policy_replay_jobs; \
                 DROP SEQUENCE greengateway.policy_replay_job_fence; \
                 DROP TABLE greengateway.policy_analysis_suppressions; \
                 DROP TABLE greengateway.mutation_approval_prepare_evidence; \
                 DROP TABLE greengateway.authority_caller_operation_ids; \
                 DROP TABLE greengateway.connection_mutation_approvals; \
                 DROP TABLE greengateway.policy_evidence_runs; \
                 DROP TABLE greengateway.policy_approvals; \
                 DROP INDEX greengateway.idx_ggw_audit_request_id; \
                 ALTER TABLE greengateway.service_tokens DROP COLUMN name; \
                 ALTER TABLE greengateway.discovery_rule_suggestions \
                     DROP COLUMN generator_version, DROP COLUMN evidence_schema_version, \
                     DROP COLUMN evidence_cutoff, DROP COLUMN evidence_digest, \
                     DROP COLUMN binding_policy_etag, DROP COLUMN binding_policy_semantic_digest, \
                     DROP COLUMN binding_resource_snapshot_digest, \
                     DROP COLUMN binding_resource_snapshot_complete, \
                     DROP COLUMN binding_resource_components; \
                 DELETE FROM {LEDGER_TABLE} WHERE version >= 13;"
            ))
            .await
            .expect("v11 fixture should reconstruct");

        assert_eq!(
            apply_missing(foundation.pool(), &test_settings())
                .await
                .expect("migrations 13 onward should apply"),
            MigrateOutput::Applied {
                applied: MANIFEST.len() - 12
            }
        );
        let reopened = crate::connections::pg_store::PostgresConnectionStore::new(
            foundation.pool().clone(),
            crate::connections::model::MAX_CONNECTIONS,
        )
        .expect("post-migration store");
        let catalog = reopened
            .openapi_catalog(&record.id)
            .await
            .expect("migrated catalog should read")
            .expect("migrated catalog should remain");
        assert_eq!(catalog.catalog_revision, 1);
        assert_eq!(catalog.overlay_revision, 0);
        assert_eq!(catalog.entries[0].tool_name, "pre_overlay_tool");
        foundation
            .pool()
            .get()
            .await
            .expect("annotation-column verification checkout")
            .query(
                "SELECT title, annotations_json FROM greengateway.connection_mcp_catalog_entries LIMIT 0",
                &[],
            )
            .await
            .expect("annotation columns should resolve after migration 14");
        assert!(reopened
            .openapi_overlays()
            .await
            .expect("new overlay table should read")
            .is_empty());
        // Migration 16 is additive and records no history it did not see:
        // a Connection that predates it has no fabricated change evidence.
        let evidence: i64 = foundation
            .pool()
            .get()
            .await
            .expect("evidence verification checkout")
            .query_one(
                "SELECT COUNT(*) FROM greengateway.connection_change_evidence",
                &[],
            )
            .await
            .expect("the evidence table should resolve after migration 16")
            .get(0);
        assert_eq!(evidence, 0);
    }

    /// Migration 17 adds the roster's capability advertisement without
    /// inventing one: a member row a schema-16 gateway wrote (it is still
    /// heartbeating while the upgrade runs) comes through advertising
    /// nothing, the gateway that predates the column can keep refreshing
    /// that row with its own unchanged statement, and the column refuses
    /// anything outside its bounds.
    #[tokio::test]
    async fn migration_seventeen_advertises_nothing_for_a_member_that_predates_it() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v16 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 16)
            .count();
        for migration in &MANIFEST[..through_v16] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 16 should apply");
        }
        // A schema-16 gateway's heartbeat, reduced to the columns that
        // matter here: like the real statement, it names no capabilities.
        let schema_16_heartbeat = "INSERT INTO greengateway.cluster_members AS m
                 (deployment_id, instance_id, boot_id, binary_version,
                  schema_version_min, schema_version_max,
                  document_version_min, document_version_max, fingerprint)
             VALUES ('deploy-migration-tests', $1::text::uuid, $2::text::uuid, '1.0.1',
                     16, 16, 0, 0, repeat('a', 64))
             ON CONFLICT (instance_id) DO UPDATE SET
                 boot_id = EXCLUDED.boot_id,
                 last_heartbeat_at = now()";
        let instance = uuid::Uuid::new_v4().to_string();
        let boot = uuid::Uuid::new_v4().to_string();
        client
            .execute(schema_16_heartbeat, &[&instance, &boot])
            .await
            .expect("a schema-16 member row should insert");
        drop(client);

        assert_eq!(
            apply_missing(foundation.pool(), &test_settings())
                .await
                .expect("migrations 17 onward should apply"),
            MigrateOutput::Applied {
                applied: MANIFEST.len() - through_v16
            }
        );
        let client = foundation
            .pool()
            .get()
            .await
            .expect("verification checkout");
        let advertised = "SELECT capabilities FROM greengateway.cluster_members
             WHERE instance_id = $1::text::uuid";
        assert_eq!(
            client
                .query_one(advertised, &[&instance])
                .await
                .expect("the member row should read")
                .get::<_, String>(0),
            "",
            "a row that predates the column advertises nothing"
        );
        client
            .execute(schema_16_heartbeat, &[&instance, &boot])
            .await
            .expect("the older gateway's heartbeat still runs against the migrated schema");
        assert_eq!(
            client
                .query_one(advertised, &[&instance])
                .await
                .expect("the member row should read")
                .get::<_, String>(0),
            ""
        );

        let set_capabilities = "UPDATE greengateway.cluster_members SET capabilities = $2
             WHERE instance_id = $1::text::uuid";
        let within_bounds = std::iter::repeat_n("a".repeat(64), 32)
            .collect::<Vec<_>>()
            .join(",");
        for accepted in ["operation_requirements", "a,b_2", within_bounds.as_str()] {
            client
                .execute(set_capabilities, &[&instance, &accepted])
                .await
                .unwrap_or_else(|error| panic!("{accepted:?} is within bounds: {error}"));
        }
        let too_many = std::iter::repeat_n("a", 33).collect::<Vec<_>>().join(",");
        let too_long = "a".repeat(65);
        for refused in [
            ",",
            "a,",
            ",a",
            "a,,b",
            "Operation_requirements",
            "1a",
            "_a",
            "a b",
            "a;b",
            "a-b",
            too_many.as_str(),
            too_long.as_str(),
        ] {
            let error = client
                .execute(set_capabilities, &[&instance, &refused])
                .await
                .expect_err("an out-of-bounds advertisement must be refused");
            assert_eq!(
                error.code().map(|state| state.code()),
                Some("23514"),
                "{refused:?} must fail the check constraint: {error}"
            );
        }
    }

    /// Migration 18 is additive and records no history it did not see: a
    /// service token rotated and revoked before it, and a JWT revocation
    /// written before it, keep their rows exactly and gain no fabricated
    /// change evidence. The first change after it is the first evidence.
    #[tokio::test]
    async fn migration_eighteen_fabricates_no_evidence_for_existing_tokens_or_revocations() {
        use crate::storage::ServiceTokenStore;

        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v17 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 17)
            .count();
        for migration in &MANIFEST[..through_v17] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 17 should apply");
        }
        drop(client);

        // Schema-17 state: two tokens created, one then rotated and one
        // revoked, and a JWT revocation, each written the way a schema-17
        // gateway wrote it, without any evidence. (This build's create
        // records its issue's evidence, so it cannot stand in for that
        // gateway's create.)
        let store = crate::storage::postgres_service_tokens::PostgresServiceTokenStore::new(
            foundation.pool().clone(),
        );
        let (live, revoked) = ("token_schema_17_live", "token_schema_17_revoked");
        let client = foundation.pool().get().await.expect("fixture checkout");
        for (id, digit, revision) in [(live, '1', 1_i64), (revoked, '2', 2)] {
            client
                .execute(
                    "INSERT INTO greengateway.service_tokens \
                         (id, token_hash, token_prefix, scopes_json, created_by, revision, \
                          security_revision) \
                     VALUES ($1, repeat($2, 64), 'ggw_' || repeat($2, 10), \
                             '[\"admin:tokens:read\"]', 'schema-17-admin', 1, $3)",
                    &[&id, &digit.to_string(), &revision],
                )
                .await
                .expect("a schema-17 create");
        }
        client
            .execute(
                "UPDATE greengateway.security_revision_state SET last_revision = 2",
                &[],
            )
            .await
            .expect("the creates' shared revisions");
        client
            .execute(
                "UPDATE greengateway.service_tokens SET revision = 2 WHERE id = $1",
                &[&live],
            )
            .await
            .expect("a schema-17 rotate");
        client
            .execute(
                "UPDATE greengateway.service_tokens SET revoked_at = now(), revision = 2 \
                 WHERE id = $1",
                &[&revoked],
            )
            .await
            .expect("a schema-17 revoke");
        client
            .execute(
                "INSERT INTO greengateway.jwt_revocations \
                     (issuer, jti_hash, actor_user_id, security_revision) \
                 VALUES ('https://issuer.example', repeat('b', 64), 'operator:revoke-jwt', 1)",
                &[],
            )
            .await
            .expect("a schema-17 JWT revocation");
        let snapshot = |table: &'static str| {
            let pool = foundation.pool().clone();
            async move {
                pool.get()
                    .await
                    .expect("snapshot checkout")
                    .query(
                        &format!(
                            "SELECT row_to_json(t)::text FROM greengateway.{table} t \
                             ORDER BY row_to_json(t)::text"
                        ),
                        &[],
                    )
                    .await
                    .expect("snapshot rows")
                    .iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect::<Vec<_>>()
            }
        };
        // Migration 39 later gives every row an empty name.
        let tokens_before = snapshot("service_tokens")
            .await
            .into_iter()
            .map(|row| {
                row.strip_suffix('}')
                    .map(|row| format!("{row},\"name\":null}}"))
                    .expect("a JSON object")
            })
            .collect::<Vec<_>>();
        let revocations_before = snapshot("jwt_revocations").await;
        drop(client);

        assert_eq!(
            apply_missing(foundation.pool(), &test_settings())
                .await
                .expect("migration 18 should apply"),
            MigrateOutput::Applied {
                applied: MANIFEST.len() - through_v17
            }
        );
        assert_eq!(snapshot("service_tokens").await, tokens_before);
        assert_eq!(snapshot("jwt_revocations").await, revocations_before);
        assert!(
            snapshot("service_token_change_evidence").await.is_empty(),
            "no evidence is fabricated for changes that predate the table"
        );
        assert!(snapshot("jwt_revocation_evidence").await.is_empty());

        store
            .rotate(
                live,
                &crate::auth::change_actor::ChangeActor::for_test("schema-18-admin"),
            )
            .await
            .expect("rotate after the migration")
            .expect("the token exists");
        let evidence = snapshot("service_token_change_evidence").await;
        assert_eq!(evidence.len(), 1, "{evidence:?}");
        assert!(
            evidence[0].contains("\"actor_user_id\":\"schema-18-admin\"")
                && evidence[0].contains("\"prior_version\":2")
                && evidence[0].contains("\"new_version\":3"),
            "{evidence:?}"
        );
    }

    /// Migration 20 seeds a contract fence that demands nothing, and the
    /// database itself keeps it forward-only: a raise that advances the
    /// generation and lowers nothing is accepted, and every write that would
    /// lower it, keep its generation, remove it, or truncate it is refused,
    /// whoever sends it. The backfill ledger starts empty and holds only the
    /// three states, with a finish instant exactly when one finished.
    #[tokio::test]
    async fn migration_twenty_seeds_an_open_fence_that_only_moves_forward() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("migrate up");
        let client = foundation.pool().get().await.expect("checkout");

        let seeded = client
            .query_one(
                "SELECT generation, minimum_schema, capabilities,
                        raised_at IS NULL AS never_raised, raised_by IS NULL AS unattributed,
                        (SELECT count(*) FROM greengateway.contract_fence) AS rows,
                        (SELECT count(*) FROM greengateway.schema_backfills) AS backfills
                 FROM greengateway.contract_fence WHERE singleton",
                &[],
            )
            .await
            .expect("the fence is seeded");
        assert_eq!(seeded.get::<_, i64>("generation"), 0);
        assert_eq!(seeded.get::<_, i32>("minimum_schema"), 0);
        assert_eq!(seeded.get::<_, String>("capabilities"), "");
        assert!(seeded.get::<_, bool>("never_raised"));
        assert!(seeded.get::<_, bool>("unattributed"));
        assert_eq!(seeded.get::<_, i64>("rows"), 1);
        assert_eq!(seeded.get::<_, i64>("backfills"), 0);

        let raise = "UPDATE greengateway.contract_fence
             SET generation = $1, minimum_schema = $2, capabilities = $3,
                 raised_at = now(), raised_by = 'fixture.raise'
             WHERE singleton";
        for (generation, minimum, capabilities) in [
            (1_i64, 19_i32, "operation_requirements"),
            (2, 19, "operation_requirements,policy_role_descriptions"),
            (3, 20, "operation_requirements,policy_role_descriptions"),
        ] {
            assert_eq!(
                client
                    .execute(raise, &[&generation, &minimum, &capabilities])
                    .await
                    .unwrap_or_else(|error| panic!(
                        "generation {generation} moves forward: {error}"
                    )),
                1
            );
        }
        for (generation, minimum, capabilities, what) in [
            (
                4_i64,
                19_i32,
                "operation_requirements,policy_role_descriptions",
                "a lower minimum schema",
            ),
            (4, 20, "policy_role_descriptions", "a dropped capability"),
            (4, 20, "", "every capability dropped"),
            (
                3,
                20,
                "operation_requirements,policy_role_descriptions",
                "no new generation",
            ),
            (
                2,
                21,
                "operation_requirements,policy_role_descriptions",
                "an older generation",
            ),
        ] {
            let error = client
                .execute(raise, &[&generation, &minimum, &capabilities])
                .await
                .expect_err(what);
            assert_eq!(
                error.code().map(|state| state.code()),
                Some("23001"),
                "{what} must be refused by the trigger: {error}"
            );
        }
        for statement in [
            "DELETE FROM greengateway.contract_fence",
            "TRUNCATE greengateway.contract_fence",
        ] {
            let error = client
                .batch_execute(statement)
                .await
                .expect_err("the fence is never removed");
            assert_eq!(
                error.code().map(|state| state.code()),
                Some("23001"),
                "{statement}: {error}"
            );
        }
        assert_eq!(
            client
                .execute(
                    "INSERT INTO greengateway.contract_fence (singleton) VALUES (true)",
                    &[],
                )
                .await
                .expect_err("one fence per database")
                .code()
                .map(|state| state.code()),
            Some("23505")
        );
        let kept = client
            .query_one(
                "SELECT generation, minimum_schema, capabilities FROM greengateway.contract_fence",
                &[],
            )
            .await
            .expect("the fence is still there");
        assert_eq!(kept.get::<_, i64>(0), 3);
        assert_eq!(kept.get::<_, i32>(1), 20);
        assert_eq!(
            kept.get::<_, String>(2),
            "operation_requirements,policy_role_descriptions"
        );
        // The column bounds are the roster's. Each value keeps every fenced
        // name, so the trigger lets it through to the check constraint.
        for refused in [
            "operation_requirements,,policy_role_descriptions",
            "operation_requirements,policy_role_descriptions,Future",
            "operation_requirements,policy_role_descriptions,a-b",
        ] {
            let error = client
                .execute(raise, &[&4_i64, &20_i32, &refused])
                .await
                .expect_err("an out-of-bounds fence");
            assert_eq!(
                error.code().map(|state| state.code()),
                Some("23514"),
                "{refused:?}: {error}"
            );
        }

        for (state, finished, accepted) in [
            ("running", false, true),
            ("verified", true, true),
            ("failed", true, true),
            ("running", true, false),
            ("verified", false, false),
            ("complete", true, false),
        ] {
            client
                .execute("DELETE FROM greengateway.schema_backfills", &[])
                .await
                .expect("clear");
            let inserted = client
                .execute(
                    "INSERT INTO greengateway.schema_backfills (name, state, finished_at)
                     VALUES ('fixture_backfill', $1, CASE WHEN $2 THEN now() END)",
                    &[&state, &finished],
                )
                .await;
            assert_eq!(
                inserted.is_ok(),
                accepted,
                "{state} finished={finished}: {inserted:?}"
            );
        }
    }

    /// Startup reads the contract fence before any other authority state:
    /// a fence this build does not meet refuses it with the numbers and the
    /// remedy, and a fence that cannot be read refuses it too.
    #[tokio::test]
    async fn startup_refuses_a_build_the_contract_fence_excludes() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("migrate up");
        let started = super::super::postgres::PostgresFoundation::start_if_selected(&config)
            .await
            .expect("an open fence admits this build");
        assert!(started.is_some());

        let client = foundation.pool().get().await.expect("checkout");
        client
            .execute(
                "UPDATE greengateway.contract_fence
                 SET generation = 1, capabilities = 'future_capability',
                     raised_at = now(), raised_by = 'fixture.newer_build'
                 WHERE singleton",
                &[],
            )
            .await
            .expect("a newer build raises the fence");
        let error = expect_startup_failure(
            super::super::postgres::PostgresFoundation::start_if_selected(&config).await,
        );
        assert!(
            matches!(
                error,
                super::super::postgres::PostgresFoundationError::ContractFenced { exclusion }
                    if exclusion.generation == 1 && exclusion.missing_capabilities == 1
            ),
            "{error}"
        );
        let rendered = error.to_string();
        assert!(rendered.contains("contract fence"), "{rendered}");
        assert!(
            !rendered.contains("future_capability"),
            "an unrecognized name is counted, never echoed: {rendered}"
        );
        // The fence is read before the deployment binding is touched: an
        // excluded build pointed at another deployment's database is
        // refused by the fence, having written nothing.
        let mut elsewhere = config.clone();
        elsewhere.deployment_id = Some("deploy-elsewhere".to_owned());
        let elsewhere_error = expect_startup_failure(
            super::super::postgres::PostgresFoundation::start_if_selected(&elsewhere).await,
        );
        assert!(
            matches!(
                elsewhere_error,
                super::super::postgres::PostgresFoundationError::ContractFenced { .. }
            ),
            "{elsewhere_error}"
        );

        client
            .batch_execute(
                "ALTER TABLE greengateway.contract_fence RENAME TO contract_fence_hidden",
            )
            .await
            .expect("hide the fence");
        let unreadable = expect_startup_failure(
            super::super::postgres::PostgresFoundation::start_if_selected(&config).await,
        );
        client
            .batch_execute(
                "ALTER TABLE greengateway.contract_fence_hidden RENAME TO contract_fence",
            )
            .await
            .expect("restore the fence");
        assert!(
            matches!(
                unreadable,
                super::super::postgres::PostgresFoundationError::ContractFenceUnreadable
            ),
            "{unreadable}"
        );
    }

    /// Migration 21 journals the evidence committed before it, in commit
    /// order (shared revision first, whatever the evidence table), under each
    /// row's own event ID and commit time, and changes no evidence row. The
    /// first change after it is journaled at the next position.
    #[tokio::test]
    async fn migration_twenty_one_journals_existing_evidence_in_commit_order() {
        use crate::storage::ServiceTokenStore;

        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v20 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 20)
            .count();
        for migration in &MANIFEST[..through_v20] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 20 should apply");
        }

        // Evidence a schema-20 gateway committed, written out of table
        // order: the JWT revocation took revision 3, the token rotate
        // revision 4 and the Connection delete revision 5.
        let connection_event = uuid::Uuid::new_v4().to_string();
        let token_event = uuid::Uuid::new_v4().to_string();
        let jwt_event = uuid::Uuid::new_v4().to_string();
        client
            .execute(
                "INSERT INTO greengateway.connection_change_evidence \
                     (event_id, operation_id, actor_user_id, action, connection_id, \
                      prior_version, security_revision, committed_at) \
                 VALUES ($1::text::uuid, gen_random_uuid(), 'schema-20-admin', \
                         'connection.delete', gen_random_uuid(), 2, 5, \
                         '2026-10-01T00:00:05Z')",
                &[&connection_event],
            )
            .await
            .expect("a schema-20 Connection delete");
        client
            .execute(
                "INSERT INTO greengateway.service_token_change_evidence \
                     (event_id, operation_id, actor_user_id, action, token_id, \
                      prior_version, new_version, security_revision, committed_at) \
                 VALUES ($1::text::uuid, gen_random_uuid(), 'schema-20-admin', \
                         'service_token.rotate', 'tok-schema-20', 1, 2, 4, \
                         '2026-10-01T00:00:04Z')",
                &[&token_event],
            )
            .await
            .expect("a schema-20 token rotate");
        client
            .execute(
                "INSERT INTO greengateway.jwt_revocation_evidence \
                     (event_id, operation_id, actor_user_id, action, issuer, jti_hash, \
                      security_revision, committed_at) \
                 VALUES ($1::text::uuid, gen_random_uuid(), 'operator:revoke-jwt', \
                         'jwt.revoke', 'https://issuer.example', repeat('c', 64), 3, \
                         '2026-10-01T00:00:03Z')",
                &[&jwt_event],
            )
            .await
            .expect("a schema-20 JWT revocation");
        let evidence_snapshot = || async {
            let mut rows = Vec::new();
            for table in [
                "connection_change_evidence",
                "service_token_change_evidence",
                "jwt_revocation_evidence",
            ] {
                rows.extend(
                    client
                        .query(
                            &format!("SELECT row_to_json(t)::text FROM greengateway.{table} t"),
                            &[],
                        )
                        .await
                        .expect("evidence snapshot")
                        .iter()
                        .map(|row| row.get::<_, String>(0)),
                );
            }
            rows
        };
        let evidence_before = evidence_snapshot().await;

        // Migration 21 alone, so a later migration's columns cannot read as
        // a change to the evidence it journals.
        apply_one(&client, &MANIFEST[through_v20], &test_settings())
            .await
            .expect("migration 21 should apply");
        assert_eq!(evidence_snapshot().await, evidence_before);

        // Commit order, each row journaled at its own commit time (the
        // fixture committed revision N at second N).
        let journal: Vec<(i64, String, String, bool)> = client
            .query(
                "SELECT position, event_id::text, source, \
                        journaled_at = '2026-10-01T00:00:00Z'::timestamptz \
                            + make_interval(secs => position + 2) \
                 FROM greengateway.authority_event_journal ORDER BY position",
                &[],
            )
            .await
            .expect("the journal reads")
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
            .collect();
        assert_eq!(
            journal,
            [
                (1, jwt_event, "jwt_revocation_evidence".to_owned(), true),
                (
                    2,
                    token_event,
                    "service_token_change_evidence".to_owned(),
                    true
                ),
                (
                    3,
                    connection_event,
                    "connection_change_evidence".to_owned(),
                    true
                ),
            ]
        );
        let state = client
            .query_one(
                "SELECT last_position, retained_events, capacity, authority_id IS NULL \
                 FROM greengateway.authority_event_state WHERE singleton",
                &[],
            )
            .await
            .expect("the state row exists");
        assert_eq!(
            (
                state.get::<_, i64>(0),
                state.get::<_, i64>(1),
                state.get::<_, i64>(2),
                state.get::<_, bool>(3)
            ),
            (3, 3, 1_000_000, true)
        );
        let cursors: i64 = client
            .query_one(
                "SELECT count(*) FROM greengateway.authority_event_cursors",
                &[],
            )
            .await
            .expect("the cursor table exists")
            .get(0);
        assert_eq!(cursors, 0, "no consumer exists until a dispatcher claims");
        drop(client);
        assert_eq!(
            apply_missing(foundation.pool(), &test_settings())
                .await
                .expect("the migrations after 21 should apply"),
            MigrateOutput::Applied {
                applied: MANIFEST.len() - through_v20 - 1
            }
        );

        let store = crate::storage::postgres_service_tokens::PostgresServiceTokenStore::new(
            foundation.pool().clone(),
        );
        let actor = crate::auth::change_actor::ChangeActor::for_test("schema-21-admin");
        let token = store
            .create(
                crate::auth::tokens::CreateTokenRequest {
                    name: None,
                    scopes: vec!["admin:tokens:read".to_owned()],
                    created_by: "schema-21-admin".to_owned(),
                    expires_at: None,
                },
                &actor,
            )
            .await
            .expect("a token creates");
        store
            .revoke(&token.record.id, &actor)
            .await
            .expect("the revoke commits")
            .expect("the token exists");
        let head: Option<i64> = foundation
            .pool()
            .get()
            .await
            .expect("checkout")
            .query_one(
                "SELECT max(position) FROM greengateway.authority_event_journal",
                &[],
            )
            .await
            .expect("the journal reads")
            .get(0);
        // The issue (since migration 27) and the revoke, after the three.
        assert_eq!(head, Some(5));
    }

    /// Migration 24 adds the actor's kind, auth mode and issuer to the three
    /// journaled evidence tables and backfills nothing: evidence committed before it
    /// keeps every other column as it was and records none of the three. From
    /// then on each table refuses a row that records some but not all of
    /// them, a pairing authentication cannot produce, or an issuer for an
    /// actor that has none.
    #[tokio::test]
    async fn migration_twenty_four_adds_actor_metadata_and_guesses_none_for_existing_evidence() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v23 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 23)
            .count();
        for migration in &MANIFEST[..through_v23] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 23 should apply");
        }

        // One row in each table, as a schema-23 gateway wrote it.
        client
            .batch_execute(
                "INSERT INTO greengateway.connection_change_evidence \
                     (event_id, operation_id, actor_user_id, action, connection_id, \
                      prior_version, security_revision) \
                 VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-23-admin', \
                         'connection.delete', gen_random_uuid(), 2, 3); \
                 INSERT INTO greengateway.service_token_change_evidence \
                     (event_id, operation_id, actor_user_id, action, token_id, \
                      prior_version, new_version, security_revision) \
                 VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-23-admin', \
                         'service_token.revoke', 'tok-schema-23', 1, 2, 2); \
                 INSERT INTO greengateway.jwt_revocation_evidence \
                     (event_id, operation_id, actor_user_id, action, issuer, jti_hash, \
                      security_revision) \
                 VALUES (gen_random_uuid(), gen_random_uuid(), 'operator:revoke-jwt', \
                         'jwt.revoke', 'https://issuer.example', repeat('d', 64), 1);",
            )
            .await
            .expect("schema-23 evidence");
        const TABLES: [&str; 3] = [
            "connection_change_evidence",
            "service_token_change_evidence",
            "jwt_revocation_evidence",
        ];
        let snapshot = |without_metadata: bool| {
            let client = &client;
            async move {
                let mut rows = Vec::new();
                for table in TABLES {
                    let projection = if without_metadata {
                        "row_to_json(t)::jsonb - 'actor_kind' - 'actor_auth_mode' - 'actor_issuer'"
                    } else {
                        "row_to_json(t)::jsonb"
                    };
                    rows.extend(
                        client
                            .query(
                                &format!("SELECT ({projection})::text FROM greengateway.{table} t"),
                                &[],
                            )
                            .await
                            .expect("evidence snapshot")
                            .iter()
                            .map(|row| row.get::<_, String>(0)),
                    );
                }
                rows
            }
        };
        let before = snapshot(false).await;
        assert_eq!(before.len(), 3);

        apply_one(&client, &MANIFEST[through_v23], &test_settings())
            .await
            .expect("migration 24 should apply");
        assert_eq!(snapshot(true).await, before, "no other column changed");
        for table in TABLES {
            let unrecorded: i64 = client
                .query_one(
                    &format!(
                        "SELECT count(*) FROM greengateway.{table} \
                         WHERE actor_kind IS NULL AND actor_auth_mode IS NULL \
                           AND actor_issuer IS NULL"
                    ),
                    &[],
                )
                .await
                .expect("the new columns read")
                .get(0);
            assert_eq!(
                unrecorded, 1,
                "{table}: nothing is guessed into an older row"
            );
        }

        // Every table holds the same rule.
        let insert = |table: &'static str| match table {
            "connection_change_evidence" => {
                "INSERT INTO greengateway.connection_change_evidence \
                     (event_id, operation_id, actor_user_id, action, connection_id, \
                      prior_version, security_revision, actor_kind, actor_auth_mode, \
                      actor_issuer) \
                 VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-24-admin', \
                         'connection.delete', gen_random_uuid(), 2, 4, $1, $2, $3)"
            }
            "service_token_change_evidence" => {
                "INSERT INTO greengateway.service_token_change_evidence \
                     (event_id, operation_id, actor_user_id, action, token_id, \
                      prior_version, new_version, security_revision, actor_kind, \
                      actor_auth_mode, actor_issuer) \
                 VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-24-admin', \
                         'service_token.revoke', 'tok-schema-24', 1, 2, 4, $1, $2, $3)"
            }
            _ => {
                "INSERT INTO greengateway.jwt_revocation_evidence \
                     (event_id, operation_id, actor_user_id, action, issuer, jti_hash, \
                      security_revision, actor_kind, actor_auth_mode, actor_issuer) \
                 VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-24-admin', \
                         'jwt.revoke', 'https://issuer.example', repeat('e', 64), 4, \
                         $1, $2, $3)"
            }
        };
        let issuer = "https://idp.example.test";
        let longest_issuer = "i".repeat(crate::auth::principal::MAX_PRINCIPAL_ISSUER_BYTES);
        let oversized_issuer = format!("{longest_issuer}i");
        for table in TABLES {
            for (kind, mode, actor_issuer) in [
                (Some("principal"), Some("session_cookie"), Some(issuer)),
                (Some("principal"), Some("bearer_token"), None),
                (
                    Some("principal"),
                    Some("client_certificate"),
                    Some(longest_issuer.as_str()),
                ),
                (Some("service_token"), Some("service_token"), None),
                (Some("system"), Some("system"), None),
            ] {
                client
                    .execute(insert(table), &[&kind, &mode, &actor_issuer])
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{table} accepts {kind:?} {mode:?} {actor_issuer:?}: {error}")
                    });
            }
            for (kind, mode, actor_issuer) in [
                (Some("principal"), None, None),
                (None, Some("bearer_token"), None),
                (None, None, Some(issuer)),
                (Some("person"), Some("bearer_token"), None),
                (Some("principal"), Some("password"), None),
                (Some("principal"), Some("service_token"), None),
                (Some("principal"), Some("system"), None),
                (Some("service_token"), Some("bearer_token"), None),
                (Some("system"), Some("session_cookie"), None),
                (Some("service_token"), Some("service_token"), Some(issuer)),
                (Some("system"), Some("system"), Some(issuer)),
                (Some("principal"), Some("bearer_token"), Some("")),
                (
                    Some("principal"),
                    Some("bearer_token"),
                    Some(oversized_issuer.as_str()),
                ),
            ] {
                assert!(
                    client
                        .execute(insert(table), &[&kind, &mode, &actor_issuer])
                        .await
                        .is_err(),
                    "{table} refuses {kind:?} {mode:?} {actor_issuer:?}"
                );
            }
        }
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 25, the approved extension, applied by this build's migrator
    /// to a schema-24 database, as the rolling step applies it while
    /// prepared replicas serve: catalog evidence committed before it keeps
    /// every other column and records none of the new three, a row written
    /// the way this build and its prepared release write one still commits
    /// and records none, and from then on the table holds migration 24's
    /// rule.
    #[tokio::test]
    async fn migration_twenty_five_adds_catalog_actor_metadata_and_guesses_none() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v24 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 24)
            .count();
        for migration in &MANIFEST[..through_v24] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 24 should apply");
        }

        // The column list `record_catalog_change_evidence` wrote in the
        // prepared release and in the schema-25 release alike; this build
        // also writes the three columns migration 25 adds.
        const PREPARED_INSERT: &str = "INSERT INTO greengateway.catalog_change_evidence \
                 (event_id, operation_id, actor_user_id, action, connection_id, \
                  prior_version, new_version, overlay_revision, security_revision) \
             VALUES (gen_random_uuid(), gen_random_uuid(), $1, 'catalog.mcp.publish', \
                     gen_random_uuid(), NULL, 1, NULL, $2)";
        client
            .execute(PREPARED_INSERT, &[&"schema-24-publisher", &1_i64])
            .await
            .expect("schema-24 catalog evidence");
        let snapshot = |without_metadata: bool| {
            let client = &client;
            async move {
                let projection = if without_metadata {
                    "row_to_json(t)::jsonb - 'actor_kind' - 'actor_auth_mode' - 'actor_issuer'"
                } else {
                    "row_to_json(t)::jsonb"
                };
                client
                    .query(
                        &format!(
                            "SELECT ({projection})::text \
                             FROM greengateway.catalog_change_evidence t \
                             ORDER BY security_revision"
                        ),
                        &[],
                    )
                    .await
                    .expect("evidence snapshot")
                    .iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect::<Vec<_>>()
            }
        };
        let before = snapshot(false).await;
        assert_eq!(before.len(), 1);

        apply_one(&client, &MANIFEST[through_v24], &test_settings())
            .await
            .expect("migration 25 should apply");
        let recorded: (i64, String, String) = client
            .query_one(
                &format!("SELECT version, name, checksum FROM {LEDGER_TABLE} WHERE version = 25"),
                &[],
            )
            .await
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .expect("the ledger records migration 25");
        assert_eq!(
            recorded,
            (
                25,
                "catalog_change_evidence_actor_metadata".to_owned(),
                ROLLING_MIGRATIONS[0].checksum.to_owned()
            ),
            "this build's ledger row carries exactly the checksum its prepared release approved"
        );
        assert_eq!(snapshot(true).await, before, "no other column changed");

        // A prepared replica keeps writing during the overlap, and its rows
        // say "not recorded", like the older one.
        client
            .execute(PREPARED_INSERT, &[&"prepared-publisher", &2_i64])
            .await
            .expect("the prepared writer's row commits on schema 25");
        let unrecorded: i64 = client
            .query_one(
                "SELECT count(*) FROM greengateway.catalog_change_evidence \
                 WHERE actor_kind IS NULL AND actor_auth_mode IS NULL AND actor_issuer IS NULL",
                &[],
            )
            .await
            .expect("the new columns read")
            .get(0);
        assert_eq!(unrecorded, 2, "nothing is guessed into either row");

        // Migration 24's rule, on the table it left out.
        const INSERT: &str = "INSERT INTO greengateway.catalog_change_evidence \
                 (event_id, operation_id, actor_user_id, action, connection_id, \
                  prior_version, new_version, overlay_revision, security_revision, \
                  actor_kind, actor_auth_mode, actor_issuer) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-25-publisher', \
                     'catalog.openapi.publish', gen_random_uuid(), 1, 2, 0, 3, $1, $2, $3)";
        let issuer = "https://idp.example.test";
        let longest_issuer = "i".repeat(crate::auth::principal::MAX_PRINCIPAL_ISSUER_BYTES);
        let oversized_issuer = format!("{longest_issuer}i");
        for (kind, mode, actor_issuer) in [
            (Some("principal"), Some("session_cookie"), Some(issuer)),
            (Some("principal"), Some("bearer_token"), None),
            (
                Some("principal"),
                Some("client_certificate"),
                Some(longest_issuer.as_str()),
            ),
            (Some("service_token"), Some("service_token"), None),
            (Some("system"), Some("system"), None),
        ] {
            client
                .execute(INSERT, &[&kind, &mode, &actor_issuer])
                .await
                .unwrap_or_else(|error| {
                    panic!("accepts {kind:?} {mode:?} {actor_issuer:?}: {error}")
                });
        }
        for (kind, mode, actor_issuer) in [
            (Some("principal"), None, None),
            (None, Some("bearer_token"), None),
            (None, None, Some(issuer)),
            (Some("person"), Some("bearer_token"), None),
            (Some("principal"), Some("password"), None),
            (Some("principal"), Some("service_token"), None),
            (Some("principal"), Some("system"), None),
            (Some("service_token"), Some("bearer_token"), None),
            (Some("system"), Some("session_cookie"), None),
            (Some("service_token"), Some("service_token"), Some(issuer)),
            (Some("system"), Some("system"), Some(issuer)),
            (Some("principal"), Some("bearer_token"), Some("")),
            (
                Some("principal"),
                Some("bearer_token"),
                Some(oversized_issuer.as_str()),
            ),
        ] {
            assert!(
                client
                    .execute(INSERT, &[&kind, &mode, &actor_issuer])
                    .await
                    .is_err(),
                "refuses {kind:?} {mode:?} {actor_issuer:?}"
            );
        }
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 26 journals the admin session evidence a schema-25 gateway
    /// committed, after every event already journaled and in its own commit
    /// order, each row at its own commit time, and holds one unit of capacity
    /// for the withdrawal of every session row that exists, live or not yet
    /// pruned. It changes no evidence row and not the capacity, and from then
    /// on the journal accepts the new source and the state row keeps the held
    /// units inside the units in use.
    #[tokio::test]
    async fn migration_twenty_six_journals_session_evidence_and_holds_withdrawals() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v25 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 25)
            .count();
        for migration in &MANIFEST[..through_v25] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 25 should apply");
        }

        // What a schema-25 deployment holds: one journaled JWT revocation,
        // and the evidence of three admin sessions -- one withdrawn, one live
        // and one past its idle deadline that no prune has reached --
        // committed out of table order.
        let jwt_event = uuid::Uuid::new_v4().to_string();
        client
            .execute(
                "INSERT INTO greengateway.jwt_revocation_evidence \
                     (event_id, operation_id, actor_user_id, action, issuer, jti_hash, \
                      security_revision, committed_at, actor_kind, actor_auth_mode) \
                 VALUES ($1::text::uuid, gen_random_uuid(), 'operator:revoke-jwt', \
                         'jwt.revoke', 'https://issuer.example', repeat('c', 64), 1, \
                         '2026-10-01T00:00:09Z', 'system', 'system')",
                &[&jwt_event],
            )
            .await
            .expect("a schema-25 JWT revocation");
        client
            .execute(
                "WITH reserved AS ( \
                     UPDATE greengateway.authority_event_state \
                     SET last_position = last_position + 1, \
                         retained_events = retained_events + 1 \
                     WHERE singleton RETURNING last_position) \
                 INSERT INTO greengateway.authority_event_journal (position, event_id, source) \
                 SELECT last_position, $1::text::uuid, 'jwt_revocation_evidence' FROM reserved",
                &[&jwt_event],
            )
            .await
            .expect("its journal row");
        let session = |hash: char, idle: &str| {
            format!(
                "INSERT INTO greengateway.admin_sessions (session_hash, id, csrf_hash, user_id, \
                     issuer, key_id, token_nonce, token_ct, created_at, last_seen_at, \
                     expires_at, idle_expires_at) \
                 SELECT repeat('{hash}', 64), $1::text::uuid, repeat('c', 64), 'operator', \
                        'https://issuer.example.test', 'login-key-1', \
                        decode(repeat('00', 24), 'hex'), decode(repeat('00', 17), 'hex'), \
                        now() - interval '1 hour', now() - interval '1 hour', \
                        now() + interval '1 hour', {idle}"
            )
        };
        const EVIDENCE: &str = "INSERT INTO greengateway.admin_session_evidence \
                 (event_id, operation_id, session_id, action, reason, user_id, issuer, \
                  expires_at, committed_at) \
             VALUES ($1::text::uuid, gen_random_uuid(), $2::text::uuid, $3, $4, 'operator', \
                     'https://issuer.example.test', now() + interval '1 hour', \
                     $5::text::timestamptz)";
        let withdrawn = uuid::Uuid::new_v4().to_string();
        let live = uuid::Uuid::new_v4().to_string();
        let stale = uuid::Uuid::new_v4().to_string();
        client
            .execute(&session('a', "now() + interval '10 minutes'"), &[&live])
            .await
            .expect("a live session");
        client
            .execute(&session('b', "now() - interval '1 second'"), &[&stale])
            .await
            .expect("a session past its idle deadline");
        let mut evidence = Vec::new();
        for (session_id, action, reason, committed_at) in [
            (
                &stale,
                "admin_session.grant",
                "issued",
                "2026-10-01T00:00:04Z",
            ),
            (
                &withdrawn,
                "admin_session.withdraw",
                "logout",
                "2026-10-01T00:00:03Z",
            ),
            (
                &live,
                "admin_session.grant",
                "issued",
                "2026-10-01T00:00:05Z",
            ),
            (
                &withdrawn,
                "admin_session.grant",
                "issued",
                "2026-10-01T00:00:02Z",
            ),
        ] {
            let event_id = uuid::Uuid::new_v4().to_string();
            client
                .execute(
                    EVIDENCE,
                    &[&event_id, session_id, &action, &reason, &committed_at],
                )
                .await
                .expect("schema-25 session evidence");
            evidence.push((committed_at, event_id));
        }
        let evidence_snapshot = || {
            let client = &client;
            async move {
                client
                    .query(
                        "SELECT row_to_json(t)::text FROM greengateway.admin_session_evidence t \
                         ORDER BY event_id",
                        &[],
                    )
                    .await
                    .expect("evidence snapshot")
                    .iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect::<Vec<_>>()
            }
        };
        let evidence_before = evidence_snapshot().await;

        apply_one(&client, &MANIFEST[through_v25], &test_settings())
            .await
            .expect("migration 26 should apply");
        assert_eq!(evidence_snapshot().await, evidence_before);

        // After the existing event, in commit order, at each row's own time.
        evidence.sort();
        let journal: Vec<(i64, String, String, String)> = client
            .query(
                "SELECT position, event_id::text, source, \
                        to_char(journaled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
                 FROM greengateway.authority_event_journal ORDER BY position",
                &[],
            )
            .await
            .expect("the journal reads")
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
            .collect();
        assert_eq!(journal.len(), 5);
        assert_eq!(
            (journal[0].0, journal[0].1.as_str(), journal[0].2.as_str()),
            (1, jwt_event.as_str(), "jwt_revocation_evidence")
        );
        for (index, (committed_at, event_id)) in evidence.iter().enumerate() {
            let row = &journal[index + 1];
            assert_eq!(
                (row.0, row.1.as_str(), row.2.as_str(), row.3.as_str()),
                (
                    i64::try_from(index).expect("small") + 2,
                    event_id.as_str(),
                    "admin_session_evidence",
                    *committed_at
                )
            );
        }
        // Four journal rows added, and one unit held for each of the two
        // session rows; the capacity is the one migration 21 seeded.
        let state = client
            .query_one(
                "SELECT last_position, retained_events, reserved_withdrawals, capacity \
                 FROM greengateway.authority_event_state WHERE singleton",
                &[],
            )
            .await
            .expect("the state row exists");
        assert_eq!(
            (
                state.get::<_, i64>(0),
                state.get::<_, i64>(1),
                state.get::<_, i64>(2),
                state.get::<_, i64>(3)
            ),
            (5, 7, 2, 1_000_000)
        );

        // The source vocabulary is closed, and the held units stay inside the
        // units in use.
        assert!(client
            .execute(
                "INSERT INTO greengateway.authority_event_journal (position, event_id, source) \
                 VALUES (99, gen_random_uuid(), 'audit_events')",
                &[],
            )
            .await
            .is_err());
        assert!(client
            .execute(
                "UPDATE greengateway.authority_event_state \
                 SET reserved_withdrawals = retained_events + 1 WHERE singleton",
                &[],
            )
            .await
            .is_err());
        assert!(client
            .execute(
                "UPDATE greengateway.authority_event_state \
                 SET reserved_withdrawals = -1 WHERE singleton",
                &[],
            )
            .await
            .is_err());
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 27 lets the token evidence table record an issue and
    /// backfills nothing: a token a schema-26 gateway issued, rotated and
    /// revoked keeps its row and its two evidence rows exactly, gains no
    /// issue row, and keeps `created_by` as the only record of who issued it.
    /// From then on an issue records no prior version and new version 1, a
    /// rotate or a revoke a prior version of at least 1 and a strictly greater
    /// new one, and no other action is admitted. This build's create writes
    /// exactly the row the rule admits, bound to its outbox row and journaled.
    #[tokio::test]
    async fn migration_twenty_seven_admits_token_issue_evidence_and_backfills_nothing() {
        use crate::storage::ServiceTokenStore;

        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v26 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 26)
            .count();
        for migration in &MANIFEST[..through_v26] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 26 should apply");
        }

        // A token a schema-26 gateway issued (no evidence), rotated and
        // revoked (one row each).
        client
            .batch_execute(
                "UPDATE greengateway.security_revision_state SET last_revision = 3; \
                 INSERT INTO greengateway.service_tokens \
                     (id, token_hash, token_prefix, scopes_json, created_by, revoked_at, \
                      revision, security_revision) \
                 VALUES ('token_schema_26', repeat('3', 64), 'ggw_3333333333', \
                         '[\"admin:tokens:read\"]', 'schema-26-issuer', now(), 3, 3); \
                 INSERT INTO greengateway.service_token_change_evidence \
                     (event_id, operation_id, actor_user_id, action, token_id, \
                      prior_version, new_version, security_revision, actor_kind, \
                      actor_auth_mode) \
                 VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-26-admin', \
                         'service_token.rotate', 'token_schema_26', 1, 2, 2, 'principal', \
                         'bearer_token'), \
                        (gen_random_uuid(), gen_random_uuid(), 'schema-26-admin', \
                         'service_token.revoke', 'token_schema_26', 2, 3, 3, 'principal', \
                         'bearer_token');",
            )
            .await
            .expect("a schema-26 token's state and evidence");
        let snapshot = |table: &'static str| {
            let client = &client;
            async move {
                client
                    .query(
                        &format!(
                            "SELECT row_to_json(t)::text FROM greengateway.{table} t \
                             ORDER BY row_to_json(t)::text"
                        ),
                        &[],
                    )
                    .await
                    .expect("snapshot rows")
                    .iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect::<Vec<_>>()
            }
        };
        let tokens_before = snapshot("service_tokens").await;
        let evidence_before = snapshot("service_token_change_evidence").await;
        assert_eq!(evidence_before.len(), 2);

        apply_one(&client, &MANIFEST[through_v26], &test_settings())
            .await
            .expect("migration 27 should apply");
        assert_eq!(snapshot("service_tokens").await, tokens_before);
        assert_eq!(
            snapshot("service_token_change_evidence").await,
            evidence_before,
            "no issue row is guessed for a token issued before the migration"
        );

        const INSERT: &str = "INSERT INTO greengateway.service_token_change_evidence \
                 (event_id, operation_id, actor_user_id, action, token_id, prior_version, \
                  new_version, security_revision, actor_kind, actor_auth_mode) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-27-admin', $1, \
                     'token_schema_27', $2, $3, 9, 'principal', 'bearer_token')";
        for (action, prior, new) in [
            ("service_token.issue", None, 1_i64),
            ("service_token.rotate", Some(1_i64), 2),
            ("service_token.revoke", Some(2), 9),
        ] {
            client
                .execute(INSERT, &[&action, &prior, &new])
                .await
                .unwrap_or_else(|error| panic!("{action} {prior:?} -> {new} is admitted: {error}"));
        }
        for (action, prior, new) in [
            // An issue is the token's first revision and nothing before it.
            ("service_token.issue", Some(1_i64), 2_i64),
            ("service_token.issue", None, 2),
            ("service_token.issue", None, 0),
            // A rotate or a revoke always advances an existing revision.
            ("service_token.rotate", None, 1),
            ("service_token.revoke", None, 2),
            ("service_token.rotate", Some(0), 1),
            ("service_token.rotate", Some(2), 2),
            ("service_token.revoke", Some(3), 2),
            // The vocabulary stays closed.
            ("service_token.create", None, 1),
            ("service_token.delete", Some(1), 2),
        ] {
            assert!(
                client
                    .execute(INSERT, &[&action, &prior, &new])
                    .await
                    .is_err(),
                "{action} {prior:?} -> {new} is refused"
            );
        }
        client
            .execute(
                "DELETE FROM greengateway.service_token_change_evidence \
                 WHERE token_id = 'token_schema_27'",
                &[],
            )
            .await
            .expect("the probe rows go");
        drop(client);
        // Every later migration applies on top of the evidence it admits.
        let later = MANIFEST.len() - through_v26 - 1;
        assert_eq!(
            apply_missing(foundation.pool(), &test_settings())
                .await
                .expect("the later migrations apply"),
            if later == 0 {
                MigrateOutput::UpToDate {
                    applied: MANIFEST.len(),
                }
            } else {
                MigrateOutput::Applied { applied: later }
            }
        );

        // This build's create writes the row the rule admits: no prior
        // version, revision 1, the create outbox row's shared revision, and
        // the next journal position.
        let store = crate::storage::postgres_service_tokens::PostgresServiceTokenStore::new(
            foundation.pool().clone(),
        );
        let created = store
            .create(
                crate::auth::tokens::CreateTokenRequest {
                    name: None,
                    scopes: vec!["admin:tokens:read".to_owned()],
                    created_by: "schema-27-admin".to_owned(),
                    expires_at: None,
                },
                &crate::auth::change_actor::ChangeActor::for_test("schema-27-admin"),
            )
            .await
            .expect("a token issues after the migration");
        let client = foundation.pool().get().await.expect("checkout");
        let issued = client
            .query_one(
                "SELECT e.prior_version, e.new_version, e.security_revision, o.revision, \
                        o.from_version, o.to_version, j.source \
                 FROM greengateway.service_token_change_evidence e \
                 JOIN greengateway.security_outbox o \
                   ON o.resource_type = 'service_token' AND o.resource_id = e.token_id \
                 JOIN greengateway.authority_event_journal j ON j.event_id = e.event_id \
                 WHERE e.token_id = $1 AND e.action = 'service_token.issue'",
                &[&created.record.id],
            )
            .await
            .expect("one journaled issue row bound to the create's outbox row");
        assert_eq!(
            (
                issued.get::<_, Option<i64>>(0),
                issued.get::<_, i64>(1),
                issued.get::<_, i64>(2),
                issued.get::<_, i64>(3),
                issued.get::<_, Option<i64>>(4),
                issued.get::<_, i64>(5),
                issued.get::<_, String>(6),
            ),
            (
                None,
                1,
                4,
                4,
                None,
                1,
                "service_token_change_evidence".to_owned()
            )
        );
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 28 lets the Connection evidence table record a create, a
    /// replace and a credential binding change, and backfills nothing: a
    /// deletion a schema-27 gateway recorded keeps every column it had, sits
    /// on the connection axis its prior version always counted, and gains no
    /// successor, and no create or replace row is guessed for any Connection.
    /// From then on each action has exactly one axis and one transition, a
    /// writer must name the axis, and no other action is admitted. This
    /// build's create and credential-changing replace write exactly the rows
    /// the rule admits, bound to their outbox rows and journaled.
    #[tokio::test]
    async fn migration_twenty_eight_admits_connection_create_and_replace_evidence_and_backfills_nothing(
    ) {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v27 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 27)
            .count();
        for migration in &MANIFEST[..through_v27] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 27 should apply");
        }

        // A deletion a schema-27 gateway recorded.
        client
            .batch_execute(
                "INSERT INTO greengateway.connection_change_evidence \
                     (event_id, operation_id, actor_user_id, action, connection_id, \
                      prior_version, security_revision, actor_kind, actor_auth_mode) \
                 VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-27-admin', \
                         'connection.delete', gen_random_uuid(), 2, 3, 'principal', \
                         'bearer_token');",
            )
            .await
            .expect("a schema-27 deletion's evidence");
        let snapshot = |without_new_columns: bool| {
            let client = &client;
            async move {
                let projection = if without_new_columns {
                    "row_to_json(e)::jsonb - 'new_version' - 'revision_axis'"
                } else {
                    "row_to_json(e)::jsonb"
                };
                client
                    .query(
                        &format!(
                            "SELECT ({projection})::text \
                             FROM greengateway.connection_change_evidence e"
                        ),
                        &[],
                    )
                    .await
                    .expect("evidence snapshot")
                    .iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect::<Vec<_>>()
            }
        };
        let before = snapshot(false).await;
        assert_eq!(before.len(), 1);

        apply_one(&client, &MANIFEST[through_v27], &test_settings())
            .await
            .expect("migration 28 should apply");
        assert_eq!(snapshot(true).await, before, "no other column changed");
        let existing = client
            .query_one(
                "SELECT revision_axis, new_version FROM greengateway.connection_change_evidence",
                &[],
            )
            .await
            .expect("the existing row reads");
        assert_eq!(
            (
                existing.get::<_, String>(0),
                existing.get::<_, Option<i64>>(1)
            ),
            ("connection".to_owned(), None),
            "a deletion counts the connection axis and has no successor"
        );
        // The default existed only for the migration: a row that names no
        // axis is refused.
        assert!(
            client
                .execute(
                    "INSERT INTO greengateway.connection_change_evidence \
                         (event_id, operation_id, actor_user_id, action, connection_id, \
                          prior_version, security_revision, actor_kind, actor_auth_mode) \
                     VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-28-admin', \
                             'connection.delete', gen_random_uuid(), 2, 9, 'principal', \
                             'bearer_token')",
                    &[],
                )
                .await
                .is_err(),
            "a writer must name the revision axis"
        );

        const INSERT: &str = "INSERT INTO greengateway.connection_change_evidence \
                 (event_id, operation_id, actor_user_id, action, connection_id, revision_axis, \
                  prior_version, new_version, security_revision, actor_kind, actor_auth_mode) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'schema-28-admin', $1, \
                     gen_random_uuid(), $2, $3, $4, 9, 'principal', 'bearer_token')";
        for (action, axis, prior, new) in [
            ("connection.create", "connection", None, Some(1_i64)),
            ("connection.replace", "connection", Some(1_i64), Some(2)),
            ("credential.binding_change", "credential", Some(0), Some(1)),
            ("credential.binding_change", "credential", Some(1), Some(3)),
            ("connection.delete", "connection", Some(2), None),
        ] {
            client
                .execute(INSERT, &[&action, &axis, &prior, &new])
                .await
                .unwrap_or_else(|error| {
                    panic!("{action} on {axis} {prior:?} -> {new:?} is admitted: {error}")
                });
        }
        for (action, axis, prior, new) in [
            // A create is the first version and nothing before it.
            ("connection.create", "connection", Some(0_i64), Some(1_i64)),
            ("connection.create", "connection", None, Some(2)),
            ("connection.create", "connection", None, None),
            // A replace advances a positive version.
            ("connection.replace", "connection", None, Some(2)),
            ("connection.replace", "connection", Some(0), Some(1)),
            ("connection.replace", "connection", Some(2), Some(2)),
            ("connection.replace", "connection", Some(2), None),
            // A binding change advances the credential revision, from 0 up.
            ("credential.binding_change", "credential", None, Some(1)),
            ("credential.binding_change", "credential", Some(-1), Some(0)),
            ("credential.binding_change", "credential", Some(1), Some(1)),
            ("credential.binding_change", "credential", Some(1), None),
            // A deletion keeps a positive prior version and no successor.
            ("connection.delete", "connection", Some(0), None),
            ("connection.delete", "connection", Some(2), Some(3)),
            // Each action has exactly one axis, and the axes are closed.
            ("connection.create", "credential", None, Some(1)),
            ("connection.replace", "credential", Some(1), Some(2)),
            ("credential.binding_change", "connection", Some(0), Some(1)),
            ("connection.delete", "credential", Some(2), None),
            ("connection.create", "token", None, Some(1)),
            // The vocabulary stays closed.
            ("connection.update", "connection", Some(1), Some(2)),
            ("credential.rotate", "credential", Some(1), Some(2)),
        ] {
            assert!(
                client
                    .execute(INSERT, &[&action, &axis, &prior, &new])
                    .await
                    .is_err(),
                "{action} on {axis} {prior:?} -> {new:?} is refused"
            );
        }
        client
            .execute(
                "DELETE FROM greengateway.connection_change_evidence \
                 WHERE actor_user_id = 'schema-28-admin'",
                &[],
            )
            .await
            .expect("the probe rows go");
        drop(client);
        // Every later migration applies on top of the evidence it admits.
        let later = MANIFEST.len() - through_v27 - 1;
        assert_eq!(
            apply_missing(foundation.pool(), &test_settings())
                .await
                .expect("the later migrations apply"),
            if later == 0 {
                MigrateOutput::UpToDate {
                    applied: MANIFEST.len(),
                }
            } else {
                MigrateOutput::Applied { applied: later }
            }
        );

        // This build's create of a Connection without credential authority,
        // then a replacement that configures some: a create row, then a
        // replace row and a binding change row under one operation, each
        // carrying its outbox row's shared revision and journaled.
        let store = crate::connections::pg_store::PostgresConnectionStore::new(
            foundation.pool().clone(),
            crate::connections::model::MAX_CONNECTIONS,
        )
        .expect("the store opens");
        let write = |authentication: serde_json::Value| {
            serde_json::from_value::<crate::connections::model::ConnectionWrite>(
                serde_json::json!({
                    "display_name": "Schema 28 API",
                    "enabled": false,
                    "kind": "http_api",
                    "endpoint": {
                        "base_url": "https://migration.example.test",
                        "base_path": "/v1"
                    },
                    "authentication": authentication
                }),
            )
            .expect("the fixture Connection decodes")
        };
        let actor = crate::auth::change_actor::ChangeActor::for_test("schema-28-admin");
        let created = store
            .create(write(serde_json::json!({ "type": "none" })), &actor, None)
            .await
            .expect("a Connection creates after the migration");
        assert_eq!(created.revisions.credential, 0);
        let replaced = store
            .replace(
                &created.id,
                &created.etag(),
                write(serde_json::json!({
                    "type": "static_bearer",
                    "secret_id": "migration-token"
                })),
                &actor,
            )
            .await
            .expect("a credential-changing replace commits");
        assert_eq!(replaced.revisions.credential, 1);
        let client = foundation.pool().get().await.expect("checkout");
        let outbox: Vec<i64> = client
            .query(
                "SELECT revision FROM greengateway.security_outbox \
                 WHERE resource_type = 'connection' AND resource_id = $1 ORDER BY revision",
                &[&created.id.as_str()],
            )
            .await
            .expect("the outbox reads")
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(outbox.len(), 2, "one create and one replace outbox row");
        let recorded = client
            .query(
                "SELECT e.action, e.revision_axis, e.prior_version, e.new_version, \
                        e.security_revision, e.operation_id::text, j.source \
                 FROM greengateway.connection_change_evidence e \
                 JOIN greengateway.authority_event_journal j ON j.event_id = e.event_id \
                 WHERE e.connection_id = $1::text::uuid \
                 ORDER BY j.position",
                &[&created.id.as_str()],
            )
            .await
            .expect("the evidence reads");
        assert_eq!(
            recorded
                .iter()
                .map(|row| (
                    row.get::<_, String>(0),
                    row.get::<_, String>(1),
                    row.get::<_, Option<i64>>(2),
                    row.get::<_, Option<i64>>(3),
                    row.get::<_, i64>(4),
                    row.get::<_, String>(6),
                ))
                .collect::<Vec<_>>(),
            [
                ("connection.create", "connection", None, Some(1), outbox[0]),
                (
                    "connection.replace",
                    "connection",
                    Some(1),
                    Some(2),
                    outbox[1]
                ),
                (
                    "credential.binding_change",
                    "credential",
                    Some(0),
                    Some(1),
                    outbox[1]
                ),
            ]
            .map(|(action, axis, prior, new, revision)| (
                action.to_owned(),
                axis.to_owned(),
                prior,
                new,
                revision,
                "connection_change_evidence".to_owned()
            ))
        );
        let operations: Vec<String> = recorded.iter().map(|row| row.get(5)).collect();
        assert_ne!(
            operations[0], operations[1],
            "the create is its own operation"
        );
        assert_eq!(
            operations[1], operations[2],
            "the replace and its binding change are one operation"
        );
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 29 adds the stored policy test suite's versions and active
    /// pointer and widens the document change evidence vocabulary to name it.
    /// Every evidence row a schema-28 gateway committed is unchanged and still
    /// accepted. Afterwards the evidence CHECKs accept exactly one new pairing,
    /// `policy_tests.publish` on `policy_tests`, keep `configuration.import` to
    /// the policy and tools documents, and the suite tables refuse a document
    /// that is not a policy-tests.v1 object or an ETag of the wrong shape.
    #[tokio::test]
    async fn migration_twenty_nine_adds_the_suite_and_widens_document_evidence() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v28 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 28)
            .count();
        for migration in &MANIFEST[..through_v28] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 28 should apply");
        }

        const EVIDENCE: &str = "INSERT INTO greengateway.document_change_evidence \
                 (event_id, operation_id, actor_kind, actor_user_id, actor_auth_mode, \
                  action, resource_type, prior_version, new_version, security_revision) \
             VALUES (gen_random_uuid(), gen_random_uuid(), $1, $2, $3, $4, $5, NULL, $6, $7)";
        // What a schema-28 deployment holds: a policy publication, the tools
        // seed and an import activation.
        for (kind, actor, mode, action, resource, version, revision) in [
            (
                "principal",
                "operator",
                "bearer_token",
                "policy.publish",
                "policy",
                1_i64,
                1_i64,
            ),
            (
                "system",
                "bootstrap",
                "system",
                "tools.publish",
                "tools",
                1,
                2,
            ),
            (
                "system",
                "import-standalone",
                "system",
                "configuration.import",
                "policy",
                2,
                3,
            ),
        ] {
            client
                .execute(
                    EVIDENCE,
                    &[
                        &kind, &actor, &mode, &action, &resource, &version, &revision,
                    ],
                )
                .await
                .expect("schema-28 document evidence");
        }
        let snapshot = || {
            let client = &client;
            async move {
                client
                    .query(
                        "SELECT row_to_json(t)::text FROM greengateway.document_change_evidence t \
                         ORDER BY security_revision",
                        &[],
                    )
                    .await
                    .expect("evidence snapshot")
                    .iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect::<Vec<_>>()
            }
        };
        let before = snapshot().await;
        apply_one(&client, &MANIFEST[through_v28], &test_settings())
            .await
            .expect("migration 29 should apply");
        assert_eq!(snapshot().await, before, "existing evidence is unchanged");

        // The one new pairing is accepted.
        client
            .execute(
                EVIDENCE,
                &[
                    &"principal",
                    &"operator",
                    &"session_cookie",
                    &"policy_tests.publish",
                    &"policy_tests",
                    &1_i64,
                    &4_i64,
                ],
            )
            .await
            .expect("a policy test suite commit's evidence is accepted");
        // Every other pairing with the new resource or action is refused.
        for (action, resource) in [
            ("policy_tests.publish", "policy"),
            ("policy_tests.publish", "tools"),
            ("policy.publish", "policy_tests"),
            ("tools.publish", "policy_tests"),
            ("configuration.import", "policy_tests"),
            ("policy_tests.replace", "policy_tests"),
        ] {
            let refused = client
                .execute(
                    EVIDENCE,
                    &[
                        &"principal",
                        &"operator",
                        &"bearer_token",
                        &action,
                        &resource,
                        &9_i64,
                        &9_i64,
                    ],
                )
                .await;
            assert!(refused.is_err(), "{action} on {resource}");
        }

        // The suite tables: a version row of the documented shape, and the
        // one pointer that names it.
        const VERSION: &str = "INSERT INTO greengateway.policy_test_suite_versions \
                 (actor_user_id, diff_summary, document, document_etag) \
             VALUES ('operator', '{}'::jsonb, $1::text::jsonb, $2) RETURNING version";
        let etag = format!("\"sha256:{}\"", "a".repeat(64));
        let version: i64 = client
            .query_one(
                VERSION,
                &[&r#"{"schema_version":"policy-tests.v1","cases":[]}"#, &etag],
            )
            .await
            .expect("a policy-tests.v1 document is accepted")
            .get(0);
        const POINTER: &str = "INSERT INTO greengateway.policy_test_suite_active \
                 (active_version, document_etag, security_revision) VALUES ($1, $2, 4)";
        client
            .execute(POINTER, &[&version, &etag])
            .await
            .expect("the active pointer names a version");
        assert!(
            client.execute(POINTER, &[&version, &etag]).await.is_err(),
            "the pointer is a singleton"
        );
        assert!(
            client
                .execute(POINTER, &[&(version + 1), &etag])
                .await
                .is_err(),
            "the pointer names a stored version"
        );
        for (document, etag) in [
            (
                r#"{"schema_version":"policy-tests.v2","cases":[]}"#,
                etag.clone(),
            ),
            (r#"[{"schema_version":"policy-tests.v1"}]"#, etag.clone()),
            (r#"{"cases":[]}"#, etag.clone()),
            (
                r#"{"schema_version":"policy-tests.v1","cases":[]}"#,
                format!("sha256:{}", "a".repeat(64)),
            ),
            (
                r#"{"schema_version":"policy-tests.v1","cases":[]}"#,
                format!("\"sha256:{}\"", "A".repeat(64)),
            ),
        ] {
            assert!(
                client
                    .query_one(VERSION, &[&document, &etag])
                    .await
                    .is_err(),
                "{document} under {etag}"
            );
        }
        drop(client);
        clean_database(foundation.pool()).await;
    }

    #[tokio::test]
    async fn migration_thirty_five_preserves_approvals_and_reserves_only_keyed_revocations() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client).await.expect("ledger");
        for migration in MANIFEST.iter().take_while(|m| m.version <= 34) {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("apply schema 34");
        }
        client
            .batch_execute(
                "WITH connection AS (
                 INSERT INTO greengateway.connection_records
                 (id, schema_version, source, spec_json, connection_revision, credential_revision,
                  tls_revision, discovery_revision, status_revision, created_at, updated_at)
                 VALUES (gen_random_uuid(), 'v0', 'managed', '{}', 1, 0, 0, 0, 0,
                         '2026-09-03T00:00:00Z', '2026-09-03T00:00:00Z') RETURNING id
             )
             INSERT INTO greengateway.connection_mutation_approvals
             (id, connection_id, connection_etag, catalog_revision, tool_name, operation, method,
              definition_sha256, target_sha256, body_sha256, caller_issuer, caller_subject,
              status, created_at, expires_at)
             SELECT gen_random_uuid(), id, 'existing-etag', 1, 'tool', 'update', 'POST',
                    repeat('a', 64), repeat('b', 64), repeat('c', 64),
                    'https://issuer.example', 'caller', 'pending', 100, 1000 FROM connection;

             INSERT INTO greengateway.service_token_change_evidence
             (event_id, operation_id, action, actor_user_id, actor_kind, actor_auth_mode,
              actor_issuer, token_id, prior_version, new_version, security_revision)
             SELECT gen_random_uuid(), id::uuid, action, 'caller', 'principal', 'bearer_token',
                    'https://issuer.example', 'fixture', 1, 2, 1 FROM (VALUES
                 ('00000000-0000-7000-8000-000000000001', 'service_token.revoke'),
                 ('00000000-0000-4000-8000-000000000002', 'service_token.revoke'),
                 ('00000000-0000-7000-c000-000000000003', 'service_token.revoke'),
                 ('00000000-0000-7000-8000-000000000004', 'service_token.rotate')
             ) AS evidence(id, action)",
            )
            .await
            .expect("populate schema 34");
        const APPROVAL: &str =
            "SELECT row_to_json(a)::text FROM greengateway.connection_mutation_approvals a";
        let before: String = client
            .query_one(APPROVAL, &[])
            .await
            .expect("approval")
            .get(0);
        apply_one(&client, &MANIFEST[34], &test_settings())
            .await
            .expect("apply schema 35");
        let after: String = client
            .query_one(APPROVAL, &[])
            .await
            .expect("retained approval")
            .get(0);
        assert_eq!(after, before);
        let reservation = client.query_one(
            "SELECT operation_id::text, action FROM greengateway.authority_caller_operation_ids",
            &[],
        ).await.expect("only the keyed revoke was reserved");
        assert_eq!(
            reservation.get::<_, String>(0),
            "00000000-0000-7000-8000-000000000001"
        );
        assert_eq!(reservation.get::<_, String>(1), "service_token.revoke");
        let receipts: i64 = client
            .query_one(
                "SELECT count(*) FROM greengateway.mutation_approval_prepare_evidence",
                &[],
            )
            .await
            .expect("historical receipts")
            .get(0);
        assert_eq!(receipts, 0);
        let conflict = client
            .execute(
                "INSERT INTO greengateway.authority_caller_operation_ids (operation_id, action)
             VALUES ('00000000-0000-7000-8000-000000000001', 'mutation_approval.prepare')",
                &[],
            )
            .await
            .expect_err("a prepare cannot claim the historical revocation key");
        assert_eq!(
            conflict.code(),
            Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
        );
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 37 upgrades a populated schema-36 suggestion table: every
    /// existing row is kept exactly as it was and gains no binding, so it
    /// reads as unbound. The binding constraints are present as `NOT VALID`
    /// CHECKs and enforced on every new write: a partial binding and a
    /// malformed digest or ETag are refused, a complete binding is accepted.
    #[tokio::test]
    async fn migration_thirty_seven_adds_unbound_suggestion_bindings_and_backfills_nothing() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client).await.expect("ledger");
        for migration in MANIFEST.iter().take_while(|m| m.version <= 36) {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("apply schema 36");
        }
        const INSERT_SCHEMA_36: &str = "INSERT INTO greengateway.discovery_rule_suggestions \
             (id, suggestion_type, method, path_pattern, principal_key, proposed_rule_json, \
              rationale, evidence_json, state, created_at, updated_at) \
             VALUES ($1, 'baseline_allow', 'GET', $2, 'role:reader', '{}', 'seeded', '{}', $3, \
                     '2026-11-20T00:00:00Z', '2026-11-20T00:00:00Z')";
        for (id, path, state) in [
            ("sug-open", "/open", "open"),
            ("sug-accepted", "/accepted", "accepted"),
        ] {
            client
                .execute(INSERT_SCHEMA_36, &[&id, &path, &state])
                .await
                .expect("populate schema 36");
        }
        const ROWS: &str = "SELECT id, state, revision, updated_at \
             FROM greengateway.discovery_rule_suggestions ORDER BY id";
        let read = |rows: Vec<tokio_postgres::Row>| {
            rows.iter()
                .map(|row| {
                    (
                        row.get::<_, String>(0),
                        row.get::<_, String>(1),
                        row.get::<_, i64>(2),
                        row.get::<_, String>(3),
                    )
                })
                .collect::<Vec<_>>()
        };
        let before = read(client.query(ROWS, &[]).await.expect("schema-36 rows"));
        apply_one(&client, &MANIFEST[36], &test_settings())
            .await
            .expect("apply schema 37");
        let after = read(client.query(ROWS, &[]).await.expect("schema-37 rows"));
        assert_eq!(after, before, "existing rows are kept as they were");
        let bound: i64 = client
            .query_one(
                "SELECT count(*)::bigint FROM greengateway.discovery_rule_suggestions \
                 WHERE generator_version IS NOT NULL OR evidence_schema_version IS NOT NULL \
                    OR evidence_cutoff IS NOT NULL OR evidence_digest IS NOT NULL \
                    OR binding_policy_etag IS NOT NULL \
                    OR binding_policy_semantic_digest IS NOT NULL \
                    OR binding_resource_snapshot_digest IS NOT NULL \
                    OR binding_resource_snapshot_complete IS NOT NULL \
                    OR binding_resource_components IS NOT NULL",
                &[],
            )
            .await
            .expect("binding count")
            .get(0);
        assert_eq!(bound, 0, "nothing is backfilled");

        let constraints: Vec<(String, bool)> = client
            .query(
                "SELECT conname::text, convalidated FROM pg_constraint \
                 WHERE conrelid = 'greengateway.discovery_rule_suggestions'::regclass \
                   AND contype = 'c' AND NOT convalidated \
                 ORDER BY conname",
                &[],
            )
            .await
            .expect("constraints")
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        assert_eq!(
            constraints
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            [
                "discovery_rule_suggestions_binding_check",
                "discovery_rule_suggestions_components_check",
                "discovery_rule_suggestions_cutoff_check",
                "discovery_rule_suggestions_evidence_digest_check",
                "discovery_rule_suggestions_evidence_schema_check",
                "discovery_rule_suggestions_generator_check",
                "discovery_rule_suggestions_policy_etag_check",
                "discovery_rule_suggestions_semantic_digest_check",
                "discovery_rule_suggestions_snapshot_digest_check",
            ],
            "nine NOT VALID constraints"
        );

        const BIND: &str = "UPDATE greengateway.discovery_rule_suggestions SET \
             generator_version = $2, evidence_schema_version = $3, evidence_cutoff = $4, \
             evidence_digest = $5, binding_policy_etag = $6, binding_policy_semantic_digest = $7, \
             binding_resource_snapshot_digest = $8, binding_resource_snapshot_complete = $9, \
             binding_resource_components = $10 WHERE id = $1";
        let digest = format!("sha256:{}", "a".repeat(64));
        let etag = format!("\"sha256:{}\"", "b".repeat(64));
        let complete = (
            Some("rule-suggestions.v1".to_owned()),
            Some("rule-suggestion-evidence.v1".to_owned()),
            Some("2026-11-20T00:00:00Z".to_owned()),
            Some(digest.clone()),
            Some(etag.clone()),
            None::<String>,
            Some(digest.clone()),
            Some(true),
            Some("{}".to_owned()),
        );
        type Binding = (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<bool>,
            Option<String>,
        );
        let bind = |binding: Binding| {
            let client = &client;
            async move {
                client
                    .execute(
                        BIND,
                        &[
                            &"sug-open",
                            &binding.0,
                            &binding.1,
                            &binding.2,
                            &binding.3,
                            &binding.4,
                            &binding.5,
                            &binding.6,
                            &binding.7,
                            &binding.8,
                        ],
                    )
                    .await
            }
        };
        let mut partial = complete.clone();
        partial.3 = None;
        let mut malformed_digest = complete.clone();
        malformed_digest.3 = Some("sha256:XYZ".to_owned());
        let mut unquoted_etag = complete.clone();
        unquoted_etag.4 = Some(digest.clone());
        let mut long_version = complete.clone();
        long_version.0 = Some("v".repeat(65));
        for (case, binding) in [
            ("a partial binding", partial),
            ("a malformed evidence digest", malformed_digest),
            ("an unquoted policy ETag", unquoted_etag),
            ("an oversize generator version", long_version),
        ] {
            let refused = bind(binding)
                .await
                .expect_err("a malformed binding is refused");
            assert_eq!(
                refused.code(),
                Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
                "{case}"
            );
        }
        assert_eq!(
            bind(complete)
                .await
                .expect("a complete binding is accepted"),
            1
        );
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 38 adds the stored policy evidence run table and its two
    /// indexes to a schema-37 database, empty: nothing is backfilled, and the
    /// package is the last column, so no summary statement reads past it.
    /// The resource-snapshot pin columns are proved by
    /// `migration_thirty_eight_adds_unpinned_resource_snapshot_columns_and_backfills_nothing`.
    #[tokio::test]
    async fn migration_thirty_eight_adds_an_empty_evidence_run_table() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client).await.expect("ledger");
        for migration in MANIFEST.iter().take_while(|m| m.version <= 37) {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("apply schema 37");
        }
        let before: Option<String> = client
            .query_one(
                "SELECT to_regclass('greengateway.policy_evidence_runs')::text",
                &[],
            )
            .await
            .expect("table lookup")
            .get(0);
        assert_eq!(before, None, "schema 37 has no evidence run table");

        apply_one(&client, &MANIFEST[37], &test_settings())
            .await
            .expect("apply schema 38");

        let columns: Vec<String> = client
            .query(
                "SELECT column_name::text FROM information_schema.columns \
                 WHERE table_schema = 'greengateway' AND table_name = 'policy_evidence_runs' \
                 ORDER BY ordinal_position",
                &[],
            )
            .await
            .expect("columns")
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(
            columns,
            [
                "run_id",
                "owner_issuer",
                "owner_subject",
                "idempotency_key",
                "candidate_kind",
                "publication_version",
                "draft_id",
                "draft_revision",
                "policy_etag",
                "request_digest",
                "report_digest",
                "complete",
                "tests_included",
                "simulation_included",
                "analysis_included",
                "replay_included",
                "package_schema_version",
                "package_digest",
                "resource_snapshot_digest",
                "resource_snapshot_complete",
                "created_at",
                "expires_at",
                "package",
            ],
            "the package is the last column"
        );
        let indexes: Vec<String> = client
            .query(
                "SELECT indexname::text FROM pg_indexes \
                 WHERE schemaname = 'greengateway' AND tablename = 'policy_evidence_runs' \
                   AND indexname LIKE 'idx_%' \
                 ORDER BY indexname",
                &[],
            )
            .await
            .expect("indexes")
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(
            indexes,
            [
                "idx_ggw_policy_evidence_runs_created_at",
                "idx_ggw_policy_evidence_runs_expires_at",
            ]
        );
        let snapshot_check: Vec<(String, bool)> = client
            .query(
                "SELECT conname::text, convalidated FROM pg_constraint \
                 WHERE conrelid = 'greengateway.policy_evidence_runs'::regclass \
                   AND conname = 'policy_evidence_runs_resource_snapshot_check'",
                &[],
            )
            .await
            .expect("snapshot constraint")
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        assert_eq!(
            snapshot_check,
            [(
                "policy_evidence_runs_resource_snapshot_check".to_owned(),
                true
            )],
            "the snapshot pair is coupled by a validated table CHECK"
        );
        let rows: i64 = client
            .query_one(
                "SELECT count(*)::bigint FROM greengateway.policy_evidence_runs",
                &[],
            )
            .await
            .expect("row count")
            .get(0);
        assert_eq!(rows, 0, "nothing is backfilled");
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 39 leaves the tokens of a schema-38 database without a name,
    /// adds an empty approval table, indexes audit request IDs even where an
    /// older release stored one too long for an index, and refuses an
    /// approval by the person who asked.
    #[tokio::test]
    async fn migration_thirty_nine_adds_approvals_and_names_and_changes_no_row() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client).await.expect("ledger");
        for migration in MANIFEST.iter().take_while(|m| m.version <= 38) {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("apply schema 38");
        }
        // Hexadecimal digests do not compress into an index row.
        client
            .batch_execute(
                "INSERT INTO greengateway.audit_events \
                     (event_id, schema_version, event_type, occurred_at, request_id, source_ip, payload_json) \
                 SELECT gen_random_uuid()::text, '0.2.0', 'authz.allowed', now(), \
                        (SELECT string_agg(encode(sha256(n::text::bytea), 'hex'), '') \
                         FROM generate_series(1, 400) n), \
                        '192.0.2.1', '{}'::jsonb",
            )
            .await
            .expect("an audit event with a very long request ID");
        apply_one(&client, &MANIFEST[38], &test_settings())
            .await
            .expect("apply schema 39");

        let (approvals, name): (i64, Option<String>) = {
            let row = client
                .query_one(
                    "SELECT (SELECT count(*) FROM greengateway.policy_approvals)::bigint, \
                            (SELECT data_type::text FROM information_schema.columns \
                             WHERE table_schema = 'greengateway' AND table_name = 'service_tokens' \
                               AND column_name = 'name' AND is_nullable = 'YES')",
                    &[],
                )
                .await
                .expect("the new schema");
            (row.get(0), row.get(1))
        };
        assert_eq!((approvals, name.as_deref()), (0, Some("text")));
        let insert = |approver: &str| {
            format!(
                "INSERT INTO greengateway.policy_approvals \
                     (approval_id, state, requested_by_issuer, requested_by_subject, action, \
                      base_etag, candidate_etag, decided_by_issuer, decided_by_subject, \
                      decided_at, created_at, expires_at, candidate_json) \
                 VALUES ('pa_{}', 'approved', 'https://idp.example.test', 'asker', \
                         'policy_replaced', '\"sha256:{}\"', '\"sha256:{}\"', \
                         'https://idp.example.test', '{approver}', now(), now(), \
                         now() + interval '1 hour', '{{}}')",
                "a".repeat(32),
                "b".repeat(64),
                "c".repeat(64),
            )
        };
        assert!(
            client.batch_execute(&insert("asker")).await.is_err(),
            "nobody approves their own change"
        );
        client
            .batch_execute(&insert("approver"))
            .await
            .expect("another person approves it");
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 38 also adds resource-snapshot pin columns (issue #243,
    /// items 8 and 9) to populated schema-37 draft and replay job tables:
    /// every existing row is kept exactly as it was and gains no pin, every
    /// new column is nullable with no default, and the pin constraints are
    /// `NOT VALID` CHECKs enforced on every new write. A partial or malformed
    /// pin is refused, a full pin and its removal are accepted, and a row
    /// written by a build that names only the pre-38 columns is unpinned.
    #[tokio::test]
    async fn migration_thirty_eight_adds_unpinned_resource_snapshot_columns_and_backfills_nothing()
    {
        type Pin<'a> = (Option<&'a str>, Option<bool>, Option<&'a str>, Option<i64>);
        async fn set_pin(
            client: &tokio_postgres::Client,
            table: &str,
            id: &str,
            (digest, complete, json, revision): Pin<'_>,
        ) -> Result<u64, tokio_postgres::Error> {
            if table == "policy_drafts" {
                client
                    .execute(
                        "UPDATE greengateway.policy_drafts SET \
                         resource_snapshot_digest = $2, resource_snapshot_complete = $3, \
                         resource_snapshot_json = $4, resource_snapshot_revision = $5 \
                         WHERE draft_id = $1",
                        &[&id, &digest, &complete, &json, &revision],
                    )
                    .await
            } else {
                client
                    .execute(
                        "UPDATE greengateway.policy_replay_jobs SET \
                         resource_snapshot_digest = $2, resource_snapshot_complete = $3, \
                         resource_snapshot_json = $4 WHERE job_id = $1",
                        &[&id, &digest, &complete, &json],
                    )
                    .await
            }
        }

        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client).await.expect("ledger");
        for migration in MANIFEST.iter().take_while(|m| m.version <= 37) {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("apply schema 37");
        }
        let digest = format!("sha256:{}", "a".repeat(64));
        let etag = format!("\"sha256:{}\"", "b".repeat(64));
        // Both inserts name only the columns a schema-37 build writes; the
        // job copies the replay store's admission column list.
        let insert_draft = |draft_id: String| {
            format!(
                "INSERT INTO greengateway.policy_drafts \
                 (draft_id, owner_issuer, owner_subject, revision, base_etag, candidate_json, \
                  candidate_etag, published_etag, created_at, updated_at, expires_at) \
                 VALUES ('{draft_id}', '', 'operator', 3, '{etag}', '{{}}', '{etag}', NULL, \
                         '2026-11-29T00:00:00Z', '2026-11-29T00:00:00Z', \
                         '2026-11-30T00:00:00Z')"
            )
        };
        let insert_job = |job_id: String| {
            format!(
                "INSERT INTO greengateway.policy_replay_jobs \
                 (job_id, owner_issuer, owner_subject, idempotency_key, request_digest, \
                  actor_json, request_id, source_ip, base_etag, base_json, candidate_source, \
                  candidate_etag, candidate_json, edit_count, projections, engine_version, \
                  window_from, window_to, from_epoch_us, to_epoch_us, high_water, \
                  selected_records, first_position, last_position, max_records, \
                  candidate_draft_id, candidate_draft_revision, candidate_version, state, \
                  created_at) \
                 VALUES ('{job_id}', '', 'operator', NULL, '{digest}', '{{}}', 'req-1', \
                         '127.0.0.1', '{etag}', '{{}}', 'active', '{etag}', NULL, 0, \
                         'as_authored', 'engine-1', '2026-11-28T00:00:00Z', \
                         '2026-11-29T00:00:00Z', 1, 2, 0, 0, NULL, NULL, 1, NULL, NULL, NULL, \
                         'queued', '2026-11-29T00:00:00Z')"
            )
        };
        let draft = format!("pd_{}", "1".repeat(32));
        let job = format!("rpl_{}", "1".repeat(32));
        client
            .batch_execute(&insert_draft(draft.clone()))
            .await
            .expect("populate schema-37 drafts");
        client
            .batch_execute(&insert_job(job.clone()))
            .await
            .expect("populate schema-37 replay jobs");
        // Each row as a document without the new columns: before migration
        // 38 removing them is a no-op, after it the rest must be unchanged.
        const ROWS: &str = "SELECT (to_jsonb(t) - ARRAY['resource_snapshot_digest', \
             'resource_snapshot_complete', 'resource_snapshot_json', \
             'resource_snapshot_revision'])::text \
             FROM (SELECT * FROM greengateway.policy_drafts \
                   ORDER BY draft_id) t \
             UNION ALL \
             SELECT (to_jsonb(t) - ARRAY['resource_snapshot_digest', \
             'resource_snapshot_complete', 'resource_snapshot_json'])::text \
             FROM (SELECT * FROM greengateway.policy_replay_jobs \
                   ORDER BY job_id) t";
        let read = |rows: Vec<tokio_postgres::Row>| {
            rows.iter()
                .map(|row| row.get::<_, String>(0))
                .collect::<Vec<_>>()
        };
        let before = read(client.query(ROWS, &[]).await.expect("schema-37 rows"));
        assert_eq!(before.len(), 2);

        apply_one(&client, &MANIFEST[37], &test_settings())
            .await
            .expect("apply schema 38");

        let after = read(client.query(ROWS, &[]).await.expect("schema-38 rows"));
        assert_eq!(after, before, "existing rows are kept as they were");
        const PINNED: &str = "SELECT \
             (SELECT count(*) FROM greengateway.policy_drafts \
              WHERE resource_snapshot_digest IS NOT NULL \
                 OR resource_snapshot_complete IS NOT NULL \
                 OR resource_snapshot_json IS NOT NULL \
                 OR resource_snapshot_revision IS NOT NULL) \
             + (SELECT count(*) FROM greengateway.policy_replay_jobs \
              WHERE resource_snapshot_digest IS NOT NULL \
                 OR resource_snapshot_complete IS NOT NULL \
                 OR resource_snapshot_json IS NOT NULL)";
        let pinned: i64 = client
            .query_one(PINNED, &[])
            .await
            .expect("pin count")
            .get(0);
        assert_eq!(pinned, 0, "nothing is backfilled");

        let columns: Vec<(String, String, String, String, bool)> = client
            .query(
                "SELECT table_name::text, column_name::text, is_nullable::text, \
                        data_type::text, column_default IS NULL \
                 FROM information_schema.columns \
                 WHERE table_schema = 'greengateway' \
                   AND table_name IN ('policy_drafts', 'policy_replay_jobs', \
                                      'policy_evidence_runs') \
                   AND column_name LIKE 'resource\\_snapshot\\_%' \
                 ORDER BY table_name, ordinal_position",
                &[],
            )
            .await
            .expect("columns")
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)))
            .collect();
        let expected: Vec<(String, String, String, String, bool)> = [
            ("policy_drafts", "resource_snapshot_digest", "text"),
            ("policy_drafts", "resource_snapshot_complete", "boolean"),
            ("policy_drafts", "resource_snapshot_json", "text"),
            ("policy_drafts", "resource_snapshot_revision", "bigint"),
            ("policy_evidence_runs", "resource_snapshot_digest", "text"),
            (
                "policy_evidence_runs",
                "resource_snapshot_complete",
                "boolean",
            ),
            ("policy_replay_jobs", "resource_snapshot_digest", "text"),
            (
                "policy_replay_jobs",
                "resource_snapshot_complete",
                "boolean",
            ),
            ("policy_replay_jobs", "resource_snapshot_json", "text"),
        ]
        .into_iter()
        .map(|(table, column, data_type)| {
            (
                table.to_owned(),
                column.to_owned(),
                "YES".to_owned(),
                data_type.to_owned(),
                true,
            )
        })
        .collect();
        assert_eq!(
            columns, expected,
            "every pin column is nullable with no default"
        );

        let mut constraints: Vec<(String, bool)> = client
            .query(
                "SELECT conname::text, convalidated FROM pg_constraint \
                 WHERE conrelid IN ('greengateway.policy_drafts'::regclass, \
                                    'greengateway.policy_replay_jobs'::regclass) \
                   AND conname::text LIKE '%resource\\_snapshot%'",
                &[],
            )
            .await
            .expect("constraints")
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        constraints.sort();
        assert_eq!(
            constraints,
            [
                "policy_drafts_resource_snapshot_check",
                "policy_drafts_resource_snapshot_digest_check",
                "policy_drafts_resource_snapshot_json_check",
                "policy_drafts_resource_snapshot_revision_check",
                "policy_replay_jobs_resource_snapshot_check",
                "policy_replay_jobs_resource_snapshot_digest_check",
                "policy_replay_jobs_resource_snapshot_json_check",
            ]
            .map(|name| (name.to_owned(), false)),
            "seven NOT VALID constraints"
        );

        let document = r#"{"schema_version":"resource-snapshot.v1"}"#;
        let oversized = "x".repeat(16_385);
        let full: Pin<'_> = (Some(&*digest), Some(true), Some(document), Some(3));
        let mut refused_pins: Vec<(&str, &str, Pin<'_>)> = Vec::new();
        for table in ["policy_drafts", "policy_replay_jobs"] {
            refused_pins.extend([
                (
                    table,
                    "a digest without a document",
                    (Some(&*digest), None, None, None),
                ),
                (
                    table,
                    "a document without completeness",
                    (None, None, Some(document), Some(3)),
                ),
                (
                    table,
                    "completeness without a digest",
                    (None, Some(true), Some(document), Some(3)),
                ),
                (
                    table,
                    "a malformed digest",
                    (Some("sha256:XYZ"), Some(true), Some(document), Some(3)),
                ),
                (
                    table,
                    "a 16385-byte document",
                    (Some(&*digest), Some(true), Some(&*oversized), Some(3)),
                ),
                (
                    table,
                    "a 1-byte document",
                    (Some(&*digest), Some(true), Some("x"), Some(3)),
                ),
            ]);
        }
        refused_pins.extend([
            (
                "policy_drafts",
                "a document without a revision",
                (Some(&*digest), Some(true), Some(document), None),
            ),
            (
                "policy_drafts",
                "a revision without a document",
                (None, None, None, Some(3)),
            ),
            (
                "policy_drafts",
                "revision 0",
                (Some(&*digest), Some(true), Some(document), Some(0)),
            ),
        ]);
        for (table, case, pin) in refused_pins {
            let id = if table == "policy_drafts" {
                &draft
            } else {
                &job
            };
            let refused = set_pin(&client, table, id, pin)
                .await
                .expect_err("a partial or malformed pin is refused");
            assert_eq!(
                refused.code(),
                Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
                "{table}: {case}"
            );
        }
        for (table, id) in [("policy_drafts", &draft), ("policy_replay_jobs", &job)] {
            for (case, pin) in [
                ("a full pin", full),
                (
                    "an incomplete pin without a digest",
                    (None, Some(false), Some(document), Some(3)),
                ),
                ("no pin", (None, None, None, None)),
            ] {
                assert_eq!(
                    set_pin(&client, table, id, pin)
                        .await
                        .unwrap_or_else(|error| panic!("{table}: {case} is accepted: {error}")),
                    1,
                    "{table}: {case}"
                );
            }
        }

        client
            .batch_execute(&insert_draft(format!("pd_{}", "2".repeat(32))))
            .await
            .expect("a pre-38 draft insert still works");
        client
            .batch_execute(&insert_job(format!("rpl_{}", "2".repeat(32))))
            .await
            .expect("a pre-38 job insert still works");
        let pinned: i64 = client
            .query_one(PINNED, &[])
            .await
            .expect("pin count")
            .get(0);
        assert_eq!(
            pinned, 0,
            "a row that names only pre-38 columns is unpinned"
        );
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 36 upgrades a populated schema-35 reservation table: the
    /// keyed revoke and keyed prepare reservations stay exactly as they were,
    /// with no binding digest. The widened action CHECK, the digest's shape
    /// and the rule that every new action stores a digest are present as
    /// three `NOT VALID` constraints, the old inline CHECK is gone, and all
    /// three are enforced on every new row.
    #[tokio::test]
    async fn migration_thirty_six_keeps_existing_reservations_and_requires_a_binding_for_new_actions(
    ) {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client).await.expect("ledger");
        for migration in MANIFEST.iter().take_while(|m| m.version <= 35) {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("apply schema 35");
        }
        client
            .batch_execute(
                "INSERT INTO greengateway.authority_caller_operation_ids (operation_id, action)
                 VALUES ('00000000-0000-7000-8000-000000000001', 'service_token.revoke'),
                        ('00000000-0000-7000-8000-000000000002', 'mutation_approval.prepare')",
            )
            .await
            .expect("populate schema 35");
        const RESERVATIONS: &str = "SELECT operation_id::text, action, binding_digest \
             FROM greengateway.authority_caller_operation_ids ORDER BY operation_id";
        let read = |rows: Vec<tokio_postgres::Row>| {
            rows.iter()
                .map(|row| {
                    (
                        row.get::<_, String>(0),
                        row.get::<_, String>(1),
                        row.get::<_, Option<String>>(2),
                    )
                })
                .collect::<Vec<_>>()
        };
        let before: Vec<(String, String)> = client
            .query(
                "SELECT operation_id::text, action \
                 FROM greengateway.authority_caller_operation_ids ORDER BY operation_id",
                &[],
            )
            .await
            .expect("schema-35 reservations")
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        apply_one(&client, &MANIFEST[35], &test_settings())
            .await
            .expect("apply schema 36");
        let after = read(
            client
                .query(RESERVATIONS, &[])
                .await
                .expect("schema-36 reservations"),
        );
        assert_eq!(
            after,
            before
                .into_iter()
                .map(|(id, action)| (id, action, None))
                .collect::<Vec<_>>(),
            "existing reservations are kept and gain no digest"
        );

        let constraints: Vec<(String, bool)> = client
            .query(
                "SELECT conname::text, convalidated FROM pg_constraint \
                 WHERE conrelid = 'greengateway.authority_caller_operation_ids'::regclass \
                   AND contype = 'c' AND conname::text LIKE 'authority_caller_operation_ids_%' \
                   AND conname::text <> 'authority_caller_operation_ids_operation_id_check' \
                 ORDER BY conname",
                &[],
            )
            .await
            .expect("constraints")
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        assert_eq!(
            constraints,
            [
                (
                    "authority_caller_operation_ids_action_check".to_owned(),
                    false
                ),
                (
                    "authority_caller_operation_ids_binding_check".to_owned(),
                    false
                ),
                (
                    "authority_caller_operation_ids_binding_digest_check".to_owned(),
                    false
                ),
            ],
            "three NOT VALID constraints, and the old action CHECK is replaced"
        );

        const INSERT: &str = "INSERT INTO greengateway.authority_caller_operation_ids \
             (operation_id, action, binding_digest) VALUES ($1::text::uuid, $2, $3)";
        let digest = "a".repeat(64);
        for (index, action) in super::super::postgres_authority_events::CALLER_OPERATION_ACTIONS
            .iter()
            .enumerate()
        {
            let id = format!("00000000-0000-7000-8000-{:012x}", 0x100 + index);
            client
                .execute(INSERT, &[&id, action, &Some(digest.as_str())])
                .await
                .unwrap_or_else(|error| panic!("{action} with a digest: {error}"));
        }
        client
            .execute(
                INSERT,
                &[
                    &"00000000-0000-7000-8000-000000000003",
                    &"service_token.revoke",
                    &None::<&str>,
                ],
            )
            .await
            .expect("a keyed revoke still reserves without a digest");
        for (id, action, stored) in [
            // A new action without its digest.
            (
                "00000000-0000-7000-8000-000000000201",
                "connection.create",
                None,
            ),
            (
                "00000000-0000-7000-8000-000000000202",
                "tools.publish",
                None,
            ),
            // A digest that is not lowercase SHA-256 hex.
            (
                "00000000-0000-7000-8000-000000000203",
                "connection.create",
                Some("A".repeat(64)),
            ),
            (
                "00000000-0000-7000-8000-000000000204",
                "connection.create",
                Some("a".repeat(63)),
            ),
            // Actions no key is reserved for in PostgreSQL.
            (
                "00000000-0000-7000-8000-000000000205",
                "secret.create",
                Some(digest.clone()),
            ),
            (
                "00000000-0000-7000-8000-000000000206",
                "credential.binding_change",
                Some(digest.clone()),
            ),
            (
                "00000000-0000-7000-8000-000000000207",
                "jwt.revoke",
                Some(digest.clone()),
            ),
            // A gateway-assigned v4 ID, refused by migration 35's own CHECK.
            (
                "00000000-0000-4000-8000-000000000208",
                "connection.create",
                Some(digest.clone()),
            ),
        ] {
            let refused = client
                .execute(INSERT, &[&id, &action, &stored.as_deref()])
                .await
                .expect_err("the row does not fit");
            assert_eq!(
                refused.code(),
                Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
                "{action} {stored:?}"
            );
        }
        drop(client);
        clean_database(foundation.pool()).await;
    }

    #[tokio::test]
    async fn migration_thirty_three_preserves_existing_session_evidence_and_checks_new_rows() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client).await.expect("ledger");
        for migration in MANIFEST.iter().take_while(|m| m.version <= 32) {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("apply schema 32");
        }
        const OLD_GRANT: &str = "INSERT INTO greengateway.admin_session_evidence
            (event_id, operation_id, session_id, action, reason, user_id, expires_at)
            VALUES (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(),
                    'admin_session.grant', 'issued', 'existing', now())";
        client
            .execute(OLD_GRANT, &[])
            .await
            .expect("schema-32 grant");
        apply_one(&client, &MANIFEST[32], &test_settings())
            .await
            .expect("apply schema 33");
        let row = client
            .query_one(
                "SELECT user_id, actor_subject IS NULL AND actor_kind IS NULL
                 AND actor_auth_mode IS NULL AND actor_issuer IS NULL
             FROM greengateway.admin_session_evidence",
                &[],
            )
            .await
            .expect("historical row");
        assert_eq!(row.get::<_, String>(0), "existing");
        assert!(row.get::<_, bool>(1));
        let violation = client
            .execute(OLD_GRANT, &[])
            .await
            .expect_err("new grants require an actor");
        assert_eq!(
            violation.as_db_error().and_then(|e| e.constraint()),
            Some("admin_session_evidence_actor")
        );
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// Migration 32 makes the document and catalog evidence tables journal
    /// sources and journals the evidence a schema-31 deployment committed:
    /// after every row already journaled, both tables together in their own
    /// commit order (committed_at, then event ID), each at its own commit time,
    /// one retained unit each, with the capacity unchanged. Every evidence row
    /// stays exactly as written, including a service-token caller recorded in
    /// migration 23's vocabulary and an issuer that is not canonical. From then
    /// on a new document row pairs its kind with its auth mode as migration
    /// 24's tables do, a service token is its own kind, and the pairing CHECK
    /// is not validated over the old rows.
    #[tokio::test]
    async fn migration_thirty_two_journals_document_and_catalog_evidence_and_aligns_the_actor() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        let client = foundation.pool().get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v31 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 31)
            .count();
        for migration in &MANIFEST[..through_v31] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 31 should apply");
        }

        // What a schema-31 deployment holds: one journaled JWT revocation,
        // committed after everything below, and document and catalog evidence
        // that is not journaled, committed out of table order, two rows of it
        // in the same instant.
        let jwt_event = uuid::Uuid::new_v4().to_string();
        client
            .execute(
                "INSERT INTO greengateway.jwt_revocation_evidence \
                     (event_id, operation_id, actor_user_id, action, issuer, jti_hash, \
                      security_revision, committed_at, actor_kind, actor_auth_mode) \
                 VALUES ($1::text::uuid, gen_random_uuid(), 'operator:revoke-jwt', \
                         'jwt.revoke', 'https://issuer.example', repeat('c', 64), 9, \
                         '2026-10-01T00:00:09Z', 'system', 'system')",
                &[&jwt_event],
            )
            .await
            .expect("a schema-31 JWT revocation");
        client
            .execute(
                "WITH reserved AS ( \
                     UPDATE greengateway.authority_event_state \
                     SET last_position = last_position + 1, \
                         retained_events = retained_events + 1 \
                     WHERE singleton RETURNING last_position) \
                 INSERT INTO greengateway.authority_event_journal (position, event_id, source) \
                 SELECT last_position, $1::text::uuid, 'jwt_revocation_evidence' FROM reserved",
                &[&jwt_event],
            )
            .await
            .expect("its journal row");
        const DOCUMENT: &str = "INSERT INTO greengateway.document_change_evidence \
                 (event_id, operation_id, actor_kind, actor_user_id, actor_issuer, \
                  actor_auth_mode, action, resource_type, prior_version, new_version, \
                  security_revision, committed_at) \
             VALUES ($1::text::uuid, gen_random_uuid(), $2, $3, $4, $5, $6, $7, NULL, $8, $9, \
                     $10::text::timestamptz)";
        let mut evidence = Vec::new();
        for (kind, subject, issuer, mode, action, resource, version, revision, committed_at) in [
            // A service-token caller in migration 23's vocabulary.
            (
                "principal",
                "service-token:token_1",
                None,
                "service_token",
                "policy.publish",
                "policy",
                1_i64,
                3_i64,
                "2026-10-01T00:00:04Z",
            ),
            // An issuer as the principal carried it.
            (
                "principal",
                "operator",
                Some("https://idp.example.test/"),
                "bearer_token",
                "tools.publish",
                "tools",
                1,
                1,
                "2026-10-01T00:00:02Z",
            ),
            (
                "system",
                "import-standalone",
                None,
                "system",
                "configuration.import",
                "policy",
                2,
                5,
                "2026-10-01T00:00:06Z",
            ),
        ] {
            let event_id = uuid::Uuid::new_v4().to_string();
            client
                .execute(
                    DOCUMENT,
                    &[
                        &event_id,
                        &kind,
                        &subject,
                        &issuer,
                        &mode,
                        &action,
                        &resource,
                        &version,
                        &revision,
                        &committed_at,
                    ],
                )
                .await
                .expect("schema-31 document evidence");
            evidence.push((committed_at, event_id, "document_change_evidence"));
        }
        const CATALOG: &str = "INSERT INTO greengateway.catalog_change_evidence \
                 (event_id, operation_id, actor_user_id, action, connection_id, \
                  prior_version, new_version, overlay_revision, security_revision, \
                  committed_at, actor_kind, actor_auth_mode, actor_issuer) \
             VALUES ($1::text::uuid, gen_random_uuid(), 'operator', $2, gen_random_uuid(), \
                     NULL, 1, $3, $4, $5::text::timestamptz, $6, $7, NULL)";
        for (action, overlay, revision, committed_at, kind, mode) in [
            // Before migration 25's actor columns were written.
            (
                "catalog.mcp.publish",
                None,
                2_i64,
                "2026-10-01T00:00:02Z",
                None,
                None,
            ),
            (
                "catalog.openapi.publish",
                Some(0_i64),
                4,
                "2026-10-01T00:00:01Z",
                Some("principal"),
                Some("session_cookie"),
            ),
        ] {
            let event_id = uuid::Uuid::new_v4().to_string();
            client
                .execute(
                    CATALOG,
                    &[
                        &event_id,
                        &action,
                        &overlay,
                        &revision,
                        &committed_at,
                        &kind,
                        &mode,
                    ],
                )
                .await
                .expect("schema-31 catalog evidence");
            evidence.push((committed_at, event_id, "catalog_change_evidence"));
        }
        let snapshot = || {
            let client = &client;
            async move {
                let mut rows = Vec::new();
                for table in ["document_change_evidence", "catalog_change_evidence"] {
                    rows.extend(
                        client
                            .query(
                                &format!(
                                    "SELECT row_to_json(t)::text FROM greengateway.{table} t \
                                     ORDER BY event_id"
                                ),
                                &[],
                            )
                            .await
                            .expect("evidence snapshot")
                            .iter()
                            .map(|row| row.get::<_, String>(0)),
                    );
                }
                rows
            }
        };
        let evidence_before = snapshot().await;

        apply_one(&client, &MANIFEST[through_v31], &test_settings())
            .await
            .expect("migration 32 should apply");
        assert_eq!(
            snapshot().await,
            evidence_before,
            "old rows stay as written"
        );

        // After the existing event, both tables in one commit order, the
        // event ID breaking the tie, each at its own commit time.
        evidence.sort();
        let journal: Vec<(i64, String, String, String)> = client
            .query(
                "SELECT position, event_id::text, source, \
                        to_char(journaled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
                 FROM greengateway.authority_event_journal ORDER BY position",
                &[],
            )
            .await
            .expect("the journal reads")
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
            .collect();
        assert_eq!(journal.len(), 6);
        assert_eq!(
            (journal[0].0, journal[0].1.as_str(), journal[0].2.as_str()),
            (1, jwt_event.as_str(), "jwt_revocation_evidence")
        );
        for (index, (committed_at, event_id, source)) in evidence.iter().enumerate() {
            let row = &journal[index + 1];
            assert_eq!(
                (row.0, row.1.as_str(), row.2.as_str(), row.3.as_str()),
                (
                    i64::try_from(index).expect("small") + 2,
                    event_id.as_str(),
                    *source,
                    *committed_at
                )
            );
        }
        let state = client
            .query_one(
                "SELECT last_position, retained_events, reserved_withdrawals, capacity \
                 FROM greengateway.authority_event_state WHERE singleton",
                &[],
            )
            .await
            .expect("the state row exists");
        assert_eq!(
            (
                state.get::<_, i64>(0),
                state.get::<_, i64>(1),
                state.get::<_, i64>(2),
                state.get::<_, i64>(3)
            ),
            (6, 6, 0, 1_000_000)
        );

        // New document rows: migration 24's pairings, and nothing else. The
        // pairing CHECK is not validated over the old rows, one of which it
        // would refuse.
        let next_version = std::cell::Cell::new(10_i64);
        let new_row = |kind: &'static str, mode: &'static str, issuer: Option<&'static str>| {
            let client = &client;
            // A version of its own, so only the actor can refuse the row.
            let version = next_version.get();
            next_version.set(version + 1);
            async move {
                client
                    .execute(
                        DOCUMENT,
                        &[
                            &uuid::Uuid::new_v4().to_string(),
                            &kind,
                            &"actor",
                            &issuer,
                            &mode,
                            &"policy.publish",
                            &"policy",
                            &version,
                            &version,
                            &"2026-10-02T00:00:00Z",
                        ],
                    )
                    .await
            }
        };
        for (kind, mode, issuer) in [
            ("service_token", "service_token", None),
            (
                "principal",
                "bearer_token",
                Some("https://idp.example.test"),
            ),
            ("principal", "session_cookie", None),
            ("principal", "client_certificate", None),
            ("system", "system", None),
        ] {
            new_row(kind, mode, issuer)
                .await
                .unwrap_or_else(|error| panic!("{kind} {mode} {issuer:?}: {error}"));
        }
        for (kind, mode, issuer) in [
            ("principal", "service_token", None),
            (
                "service_token",
                "service_token",
                Some("https://idp.example.test"),
            ),
            ("service_token", "bearer_token", None),
            ("principal", "system", None),
            ("system", "session_cookie", None),
            ("person", "bearer_token", None),
        ] {
            assert!(
                new_row(kind, mode, issuer).await.is_err(),
                "{kind} {mode} {issuer:?}"
            );
        }
        let validated: bool = client
            .query_one(
                "SELECT convalidated FROM pg_constraint \
                 WHERE conname = 'document_change_evidence_actor_metadata'",
                &[],
            )
            .await
            .expect("the pairing CHECK exists")
            .get(0);
        assert!(!validated, "old rows stay as written");

        // The source vocabulary is closed and names both tables.
        for source in ["document_change_evidence", "catalog_change_evidence"] {
            client
                .execute(
                    "INSERT INTO greengateway.authority_event_journal (position, event_id, source) \
                     VALUES ((SELECT max(position) + 1 FROM greengateway.authority_event_journal), \
                             gen_random_uuid(), $1)",
                    &[&source],
                )
                .await
                .unwrap_or_else(|error| panic!("{source}: {error}"));
        }
        assert!(client
            .execute(
                "INSERT INTO greengateway.authority_event_journal (position, event_id, source) \
                 VALUES (99, gen_random_uuid(), 'security_outbox')",
                &[],
            )
            .await
            .is_err());
        drop(client);
        clean_database(foundation.pool()).await;
    }

    /// The schema-24 ledger migration 25's prepared release leaves, as this
    /// build sees it. This build serves nothing there: validate-only startup
    /// refuses naming the missing migrations and readiness reports the schema
    /// incompatible, so a replica of it started before the migration stalls
    /// the rollout rather than serving. Its `migrate check` reports exactly
    /// migrations 25 through 39 unapplied, and its `migrate up` applies them
    /// and nothing else, recording for migration 25 exactly the checksum the
    /// prepared release approved. From then on it serves, with and without
    /// development auto-migration, and its migrator has nothing left to do.
    /// A ledger whose migration 25 carries other bytes is refused by the
    /// migrator and by startup alike.
    #[tokio::test]
    async fn this_build_applies_the_approved_extension_before_it_serves() {
        use super::super::postgres::{PostgresFoundation, PostgresFoundationError};
        use crate::ha_status::{
            AuthorityObservation, PostgresReadinessAuthority, ReadinessAuthority,
        };

        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let mut strict = migration_config(&dsn_file);
        strict.database.auto_migrate = false;
        let mut dev = migration_config(&dsn_file);
        dev.database.auto_migrate = true;
        let foundation = establish(&strict).await;
        let pool = foundation.pool();
        clean_database(pool).await;
        let client = pool.get().await.expect("checkout");
        bootstrap_ledger(&client)
            .await
            .expect("migration ledger should bootstrap");
        let through_v24 = MANIFEST
            .iter()
            .take_while(|migration| migration.version <= 24)
            .count();
        for migration in &MANIFEST[..through_v24] {
            apply_one(&client, migration, &test_settings())
                .await
                .expect("migrations through 24 should apply");
        }
        let ledger = || {
            let client = &client;
            async move {
                client
                    .query(
                        &format!("SELECT version, checksum FROM {LEDGER_TABLE} ORDER BY version"),
                        &[],
                    )
                    .await
                    .expect("the ledger reads")
                    .iter()
                    .map(|row| (row.get::<_, i64>(0), row.get::<_, String>(1)))
                    .collect::<Vec<_>>()
            }
        };

        // The prepared release's schema: not served here.
        let missing = MANIFEST.len() - through_v24;
        assert_eq!(missing, 15, "migrations 25 through 39");
        let authority = PostgresReadinessAuthority::new(pool.clone());
        assert_eq!(
            read_and_validate_runtime(pool).await,
            Ok(SchemaStatus::NeedsUpgrade {
                applied: 24,
                missing
            })
        );
        let error = expect_startup_failure(PostgresFoundation::start_if_selected(&strict).await);
        assert!(
            matches!(
                error,
                PostgresFoundationError::SchemaNotReady {
                    applied: 24,
                    missing: actual_missing,
                    auto_migrate: false
                } if actual_missing == missing
            ),
            "{error}"
        );
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::IncompatibleSchema { schema_version: 24 }
        );
        assert_eq!(
            execute(&strict, true).await,
            Ok(MigrateOutput::CheckNeedsUpgrade {
                applied: 24,
                missing
            })
        );

        // The migration role's `migrate up`: migrations 25 through 39 and
        // nothing else, migration 25 under the approved checksum.
        assert_eq!(
            execute(&strict, false).await,
            Ok(MigrateOutput::Applied { applied: missing })
        );
        let expanded = ledger().await;
        assert_eq!(expanded.len(), MANIFEST.len());
        assert_eq!(
            expanded.get(through_v24),
            Some(&(25, ROLLING_MIGRATIONS[0].checksum.to_owned())),
            "the ledger records exactly what the prepared release approved"
        );
        assert_eq!(
            read_and_validate_runtime(pool).await,
            Ok(SchemaStatus::Current)
        );
        for config in [&strict, &dev] {
            let started = PostgresFoundation::start_if_selected(config)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "auto_migrate={}: this build serves the schema it applied: {error}",
                        config.database.auto_migrate
                    )
                });
            assert!(started.is_some(), "cluster mode was selected");
        }
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::Writable { schema_version: 39 }
        );
        assert_eq!(
            execute(&strict, true).await,
            Ok(MigrateOutput::CheckCurrent)
        );
        assert_eq!(
            execute(&strict, false).await,
            Ok(MigrateOutput::UpToDate {
                applied: MANIFEST.len()
            })
        );
        assert_eq!(ledger().await, expanded, "a second run changed nothing");

        // Any other migration 25: the same version, other bytes.
        client
            .execute(
                &format!("UPDATE {LEDGER_TABLE} SET checksum = $1 WHERE version = 25"),
                &[&hex_checksum("-- another migration 25")],
            )
            .await
            .expect("plant an unapproved migration 25");
        let refused = MigrateError::LedgerInvalid(LedgerProblem::ChecksumMismatch);
        assert_eq!(execute(&strict, true).await, Err(refused.clone()));
        assert_eq!(execute(&strict, false).await, Err(refused));
        for config in [&strict, &dev] {
            let error = expect_startup_failure(PostgresFoundation::start_if_selected(config).await);
            assert!(
                matches!(
                    error,
                    PostgresFoundationError::SchemaInvalid {
                        problem: LedgerProblem::ChecksumMismatch
                    }
                ),
                "auto_migrate={}: {error}",
                config.database.auto_migrate
            );
        }
        assert_eq!(
            authority.observe().await,
            AuthorityObservation::IncompatibleSchema { schema_version: 39 }
        );
        drop(client);
        clean_database(pool).await;
    }

    #[tokio::test]
    async fn check_reports_an_unmigrated_database() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;

        let status = read_and_validate(foundation.pool())
            .await
            .expect("check should classify, not fail");
        assert_eq!(status, SchemaStatus::NotInitialized);
    }

    #[tokio::test]
    async fn a_tampered_checksum_is_refused() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("setup migrate up");

        let client = foundation.pool().get().await.expect("checkout");
        client
            .execute(
                &format!("UPDATE {LEDGER_TABLE} SET checksum = '0' WHERE version = $1"),
                &[&MANIFEST[0].version],
            )
            .await
            .expect("tamper");

        let error = read_and_validate(foundation.pool())
            .await
            .expect_err("a tampered checksum must refuse service");
        assert_eq!(
            error,
            MigrateError::LedgerInvalid(LedgerProblem::ChecksumMismatch)
        );
    }

    #[tokio::test]
    async fn a_newer_gateways_migration_is_refused() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let dsn_file = write_dsn_file(&dsn);
        let config = migration_config(&dsn_file);
        let foundation = establish(&config).await;
        clean_database(foundation.pool()).await;
        apply_missing(foundation.pool(), &test_settings())
            .await
            .expect("setup migrate up");

        let client = foundation.pool().get().await.expect("checkout");
        let future_version: i64 = MANIFEST.last().expect("manifest").version + 1;
        client
            .execute(
                &format!(
                    "INSERT INTO {LEDGER_TABLE} (version, name, checksum) \
                     VALUES ($1, 'from_the_future', 'deadbeef')"
                ),
                &[&future_version],
            )
            .await
            .expect("plant a future row");

        let error = read_and_validate(foundation.pool())
            .await
            .expect_err("an unknown future version must refuse service");
        assert_eq!(
            error,
            MigrateError::LedgerInvalid(LedgerProblem::UnknownVersion)
        );
    }

    #[tokio::test]
    async fn concurrent_migrators_produce_one_applier() {
        let Some(dsn) = real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        let first_dsn = write_dsn_file(&dsn);
        let first = establish(&migration_config(&first_dsn)).await;
        let second_dsn = write_dsn_file(&dsn);
        let second = establish(&migration_config(&second_dsn)).await;
        clean_database(first.pool()).await;

        let (a, b) = {
            let settings = test_settings();
            tokio::join!(
                apply_missing(first.pool(), &settings),
                apply_missing(second.pool(), &settings),
            )
        };
        // Both succeed; one applied, the other observed an up-to-date
        // schema; and neither outcome can be a failure, because the loser
        // must not error on a schema the winner just wrote.
        let outcomes = [a.expect("first migrator"), b.expect("second migrator")];
        assert!(
            outcomes
                .iter()
                .any(|outcome| matches!(outcome, MigrateOutput::Applied { .. })),
            "exactly one migrator should apply: {outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .any(|outcome| matches!(outcome, MigrateOutput::UpToDate { .. })),
            "the other migrator should observe an applied schema: {outcomes:?}"
        );

        let client = first.pool().get().await.expect("checkout");
        let rows = client
            .query(&format!("SELECT count(*) FROM {LEDGER_TABLE}"), &[])
            .await
            .expect("count");
        assert_eq!(rows[0].get::<_, i64>(0), MANIFEST.len() as i64);
    }

    #[tokio::test]
    async fn a_runtime_role_without_ddl_cannot_migrate_but_can_validate() {
        let (Some(dsn), Some(no_ddl)) = (real_dsn(), no_ddl_dsn()) else {
            eprintln!("skipping: no test database locator pair; CI runs this test");
            return;
        };
        let _guard = REAL_DATABASE.lock().await;
        // As the privileged role: migrate, then grant the runtime role
        // exactly what validate-only startup needs.
        let privileged_dsn = write_dsn_file(&dsn);
        let privileged = establish(&migration_config(&privileged_dsn)).await;
        clean_database(privileged.pool()).await;
        apply_missing(privileged.pool(), &test_settings())
            .await
            .expect("setup migrate up");
        let grantor = privileged.pool().get().await.expect("checkout");
        grantor
            .batch_execute(&format!(
                "GRANT USAGE ON SCHEMA {SCHEMA_NAME} TO PUBLIC; \
                 GRANT SELECT ON {LEDGER_TABLE} TO PUBLIC;"
            ))
            .await
            .expect("grants");

        // The runtime role validates the current schema...
        let runtime_dsn = write_dsn_file(&no_ddl);
        let runtime = establish(&migration_config(&runtime_dsn)).await;
        assert_eq!(
            read_and_validate(runtime.pool()).await.expect("validate"),
            SchemaStatus::Current
        );

        // ...and cannot migrate a clean database: the bootstrap's CREATE
        // SCHEMA is refused by the server's own privilege check.
        clean_database(privileged.pool()).await;
        let error = apply_missing(runtime.pool(), &test_settings())
            .await
            .expect_err("a no-DDL role must not be able to migrate");
        assert_eq!(error, MigrateError::ApplyFailed);

        // The classification table entry that failure exercises, pinned
        // directly: 42501 (insufficient_privilege) is `Unavailable`, not
        // `Internal`, so a privilege boundary reads as "cannot use this
        // store" in every consumer of PR 2's error kinds.
        let runtime_client = runtime.pool().get().await.expect("checkout");
        let privilege_error = runtime_client
            .batch_execute("CREATE SCHEMA greengateway_attempted")
            .await
            .expect_err("DDL must be refused for this role");
        assert_eq!(
            super::super::postgres::classify_postgres_error(&privilege_error),
            super::super::RepositoryErrorKind::Unavailable,
            "42501 must classify as unavailable"
        );
    }

    // --- the migrator's lock session -------------------------------------
    //
    // The migrator widens its session's budgets and waits for its advisory
    // lock on a connection that must never go back to the pool: a pooled
    // connection that ran those `SET`s serves the next request with them,
    // and one that holds -- or is still queued for -- the lock keeps it
    // for as long as the pool lives, so every later `migrate up` waits it
    // out and fails. These tests stop the migrator at the moments a
    // pooled connection could leak and ask the server what it holds.
    //
    // Each runs in a database of its own: an advisory lock belongs to a
    // database, the migrator's key is fixed, and every other test database
    // has a migrator taking it. The pool's connections run behind the
    // dedicated-session tests' reply gate (`postgres_session::tests`), so
    // a cancellation lands where the test says -- after the lock statement
    // was sent -- rather than wherever scheduling puts it.
    mod lock_session {
        use std::{future::Future, pin::Pin, time::Duration};

        use super::*;
        use crate::storage::{
            contract_tests::postgres_audit_tests::{create_test_database, TestDatabase, DATABASE},
            postgres_session::tests::{
                assert_released, drive_into_window, gated_pool, holders, observer, waiters,
                ReplyGate, ANSWER_BUDGET, QUERY,
            },
        };

        /// The migrator's simple queries on a new connection are its
        /// session budgets and then the lock statement, so the lock is the
        /// second. A gate that stops anywhere else fails the tests'
        /// preconditions rather than passing them.
        const LOCK_STATEMENT: usize = 2;

        struct Harness {
            gate: ReplyGate,
            /// Shaped like the production pool where it matters here: it
            /// recycles with `ROLLBACK`, which ends a transaction and resets
            /// nothing else -- not a session setting, not a session lock.
            pool: deadpool_postgres::Pool,
            /// Outside the pool, so the observation is never made by the
            /// thing being observed.
            observer: tokio_postgres::Client,
            /// After the connections, so they close before the database
            /// drops.
            database: TestDatabase,
            /// Held until the database has dropped, as every test on a
            /// database of its own does.
            _serial: tokio::sync::MutexGuard<'static, ()>,
        }

        async fn harness() -> Option<Harness> {
            let admin_dsn = real_dsn()?;
            let serial = DATABASE.lock().await;
            let database = create_test_database(&admin_dsn).await;
            let gate = ReplyGate::new();
            let pool = gated_pool(&database.dsn, &gate);
            let observer = observer(&database.dsn).await;
            Some(Harness {
                gate,
                pool,
                observer,
                database,
                _serial: serial,
            })
        }

        /// The first shipped migration: enough for a migrator that gets
        /// the lock to have something to apply, and its lock budget is one
        /// migration's.
        fn one_migration() -> &'static [Migration] {
            &MANIFEST[..1]
        }

        fn stale_window() -> Duration {
            Duration::from_millis(crate::config::DEFAULT_CLUSTER_MEMBER_STALE_MS)
        }

        /// Hold the migrator's key on a connection of its own, as a
        /// migrator already running would.
        async fn hold_the_key(harness: &Harness) -> tokio_postgres::Client {
            let holder = observer(&harness.database.dsn).await;
            holder
                .execute("SELECT pg_advisory_lock($1)", &[&*MIGRATION_LOCK_KEY])
                .await
                .expect("the holder takes the migrator's key");
            holder
        }

        /// Drive `future` until the server shows a backend queued for `key`
        /// behind its holder: the lock statement has been sent and is
        /// waiting. The condition is stable -- nothing grants the key while
        /// the holder keeps it, and the gate withholds a grant anyway -- so
        /// asking until it holds overshoots nothing.
        async fn drive_until_queued<F: Future>(
            observer: &tokio_postgres::Client,
            key: i64,
            future: Pin<&mut F>,
            what: &str,
        ) {
            let queued = async {
                while waiters(observer, key).await.is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let parked = tokio::time::timeout(ANSWER_BUDGET, async {
                tokio::select! {
                    biased;
                    _ = future => false,
                    () = queued => true,
                }
            })
            .await;
            match parked {
                Ok(true) => {}
                Ok(false) => panic!("{what} completed while another session held its lock"),
                Err(_) => panic!("{what} was not queued for its lock within {ANSWER_BUDGET:?}"),
            }
        }

        /// Cancelling `migrate up` once the server has granted its lock,
        /// before the migrator has heard, must not leave the lock held.
        ///
        /// The migrator is a future like any other: a job runner's
        /// shutdown, a startup that gives up, or a caller's `select!`
        /// drops it wherever it is parked. The gate withholds the answer
        /// to the lock statement, so the migrator is parked in the window
        /// from the moment the server grants the lock until the test drops
        /// it there.
        #[tokio::test]
        async fn a_migrator_cancelled_with_its_lock_granted_does_not_keep_it() {
            let Some(harness) = harness().await else {
                eprintln!("skipping: no test database locator; CI runs this test");
                return;
            };
            let key = *MIGRATION_LOCK_KEY;
            let settings = test_settings();

            harness.gate.hold_replies_from_nth(QUERY, LOCK_STATEMENT);
            // `Box::pin`, not `tokio::pin!`: the macro shadows the future
            // with a `Pin<&mut _>`, and dropping *that* cancels nothing.
            let mut migrate = Box::pin(apply_manifest(
                &harness.pool,
                &settings,
                one_migration(),
                stale_window(),
            ));
            drive_into_window(&harness.gate, migrate.as_mut(), "the migrator").await;
            assert!(
                !holders(&harness.observer, key).await.is_empty(),
                "the server has answered the lock statement, so it must be holding the key; \
                 the gate stopped the migrator somewhere other than the window this test covers"
            );

            drop(migrate);
            // The answer was delayed, not lost: let it arrive, as the
            // network would, at whatever is still listening.
            harness.gate.open();
            let elapsed = assert_released(
                &harness.observer,
                key,
                "the migrator was cancelled with its lock granted",
            )
            .await;
            eprintln!("cancelled migrator (granted): key released after {elapsed:?}");
            assert_eq!(
                harness.pool.status().size,
                0,
                "the cancelled migrator's connection must be closed, not recycled into the pool"
            );

            // The consequence, stated directly: the next `migrate up` takes
            // the lock and applies, and it too leaves nothing in the pool.
            let applied = apply_manifest(&harness.pool, &settings, one_migration(), stale_window())
                .await
                .expect("a later migrator must be able to take the lock a cancelled one left");
            assert_eq!(applied, MigrateOutput::Applied { applied: 1 });
            assert_eq!(
                harness.pool.status().size,
                0,
                "a finished migrator's connection is closed, not recycled into the pool"
            );
            assert_released(&harness.observer, key, "the later migrator returned").await;
        }

        /// Cancelling `migrate up` while it waits behind another migrator
        /// must not leave a session that takes the lock once that one
        /// finishes and then keeps it.
        ///
        /// A migrator queued in `pg_advisory_lock` is the second of two
        /// jobs started together, and it can wait for as long as the
        /// first one migrates. Its lock statement stays queued on the
        /// server after the client gives up, so the server grants the
        /// lock to that session when the holder lets go; only a session
        /// that has ended gives it straight back.
        #[tokio::test]
        async fn a_migrator_cancelled_while_queued_for_its_lock_does_not_take_it_later() {
            let Some(harness) = harness().await else {
                eprintln!("skipping: no test database locator; CI runs this test");
                return;
            };
            let key = *MIGRATION_LOCK_KEY;
            let settings = test_settings();
            let holder = hold_the_key(&harness).await;

            // The gate is belt and braces here: the holder already keeps
            // the migrator waiting, and the gate keeps it from hearing a
            // grant even if the key were let go early.
            harness.gate.hold_replies_from_nth(QUERY, LOCK_STATEMENT);
            let mut migrate = Box::pin(apply_manifest(
                &harness.pool,
                &settings,
                one_migration(),
                stale_window(),
            ));
            drive_until_queued(&harness.observer, key, migrate.as_mut(), "the migrator").await;

            drop(migrate);
            harness.gate.open();
            // The holder lets go: the server grants the key to whatever is
            // queued for it, the cancelled migrator's session first.
            holder
                .execute("SELECT pg_advisory_unlock($1)", &[&key])
                .await
                .expect("the holder gives the key back");
            let elapsed = assert_released(
                &harness.observer,
                key,
                "the migrator was cancelled while queued for its lock",
            )
            .await;
            eprintln!("cancelled migrator (queued): key released after {elapsed:?}");
            assert_eq!(
                harness.pool.status().size,
                0,
                "the cancelled migrator's connection must be closed, not recycled into the pool"
            );
        }

        /// A lock wait that times out must not hand the session it widened
        /// back to the pool.
        ///
        /// The migrator raises its session's `lock_timeout` and
        /// `statement_timeout` to the migration budget before it waits.
        /// Recycled, that session would serve the next pooled request
        /// with the migration job's budgets instead of the request path's.
        #[tokio::test]
        async fn a_failed_lock_wait_does_not_return_the_widened_session_to_the_pool() {
            let Some(harness) = harness().await else {
                eprintln!("skipping: no test database locator; CI runs this test");
                return;
            };
            let key = *MIGRATION_LOCK_KEY;
            let _holder = hold_the_key(&harness).await;
            // One migration's budget: the lock wait gives up after 200 ms.
            let settings = DatabaseSettings {
                migration_statement_timeout_ms: 200,
                ..test_settings()
            };

            let error = apply_manifest(&harness.pool, &settings, one_migration(), stale_window())
                .await
                .expect_err("the lock wait must time out while another session holds the key");
            assert_eq!(error, MigrateError::ApplyFailed);
            assert!(
                waiters(&harness.observer, key).await.is_empty(),
                "the timed-out lock statement must have left the queue"
            );
            assert_eq!(
                harness.pool.status().size,
                0,
                "the migrator's widened session must be closed, not recycled into the pool"
            );

            // What the next pooled request runs under: the pool's own
            // session defaults, never the migrator's budgets.
            let next = harness
                .pool
                .get()
                .await
                .expect("the pool reaches the database");
            for setting in ["lock_timeout", "statement_timeout"] {
                let shown: String = next
                    .query_one("SELECT current_setting($1)", &[&setting])
                    .await
                    .expect("a pooled session shows its settings")
                    .get(0);
                assert_ne!(
                    shown, "200ms",
                    "a pooled session must not inherit the migrator's {setting}"
                );
            }
        }
    }
}
