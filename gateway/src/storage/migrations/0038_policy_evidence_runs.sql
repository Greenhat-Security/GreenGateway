-- Migration 38: stored policy evidence runs, and resource-snapshot pins for
-- drafts and replay jobs (issue #243, items 20, 8 and 9).
--
-- A run is one evidence package, frozen when it was generated and kept so
-- its owner can fetch it again by id for one hour. A row is one run, shared
-- by every replica: any replica serves it. It is a copy of what was already
-- released, not authority: nothing here advances the security revision,
-- writes the outbox or changes what any replica enforces. Nothing writes
-- this table or these columns yet; a later release stores runs, with no
-- further schema step.
--
-- - run_id is "evr_" and 32 lowercase hex characters of operating-system
--   randomness. Every statement also matches the owner, so another
--   principal's run is indistinguishable from a missing one; only the
--   deployment-wide count and eviction and the expiry sweep do not.
-- - owner_issuer and owner_subject are the requesting principal's canonical
--   issuer (empty when it has none) and subject, bounded as authentication
--   bounds them. idempotency_key is the owner's optional key (at most 128
--   bytes), and request_digest the digest of the request that generated the
--   run: the same key with the same digest is the same run, so a retried
--   request takes no second slot. Admission serializes on a
--   transaction-scoped advisory lock, which is what keeps a key unique per
--   owner; there is no index over it, because the owner columns are wider
--   than an index entry.
-- - candidate_kind is what was packaged: a policy history version
--   (publication_version) or a server-side draft revision (draft_id and
--   draft_revision), never an inline candidate. policy_etag is that
--   candidate's ETag as the export event recorded it. Which document, never
--   its content.
-- - report_digest and complete are the package's report digest and
--   completeness. tests_included, simulation_included, analysis_included and
--   replay_included record which permission-gated sections the package
--   holds, so a fetch can check the reader's permissions for each and audit
--   it without parsing the package.
-- - package is the exact bytes served (never jsonb, which would not keep
--   them), at most 4 MiB, the package bound. package_schema_version names
--   its schema, so a later build can refuse one it does not serve, and
--   package_digest is the SHA-256 of the bytes, written by the store and
--   checked again on every read: bytes that do not reproduce it are never
--   served. package is the last column, so no summary, count or prune
--   statement reads past it.
-- - Nothing else of the request is stored: no actor, request id, source IP,
--   user agent, email, token, secret or candidate document. The package's own
--   redaction profile governs its bytes.
-- - Times are database time (ha-state-model.md section 2 rule 5).
--   expires_at is created_at plus the retention (one hour). An expired run
--   is still its owner's to read or delete until the bounded expiry sweep
--   removes it, but it is not listed, counted or found by key.
-- - Caps (unexpired runs, per owner and per deployment) are counted inside
--   the inserting transaction under the advisory lock, so two replicas
--   cannot both take the last slot. At a cap the store either refuses the
--   new run or evicts the oldest unexpired run, and reports what it evicted.
-- - Order is created_at, then run_id.
--
-- Migration 38 also adds resource-snapshot pin columns (issue #243, items 8
-- and 9) to policy_drafts and policy_replay_jobs, and two to
-- policy_evidence_runs. Each table gets columns for one resource-snapshot
-- pin: the snapshot's digest, whether it was complete and, on drafts and
-- replay jobs, the snapshot document; a draft also records the revision the
-- pin belongs to. On policy_evidence_runs a table CHECK couples the two
-- as on drafts and replay jobs: a complete snapshot always has a digest,
-- and completeness is recorded whenever a digest is, so the pair is
-- (NULL, NULL), (NULL, false), (a digest, false) or (a digest, true).
-- Nothing writes or reads them in this release. Which operation records a
-- pin, and what a missing or stale pin means at use time, is defined by the
-- release that first writes them. Every column is nullable with no default
-- and no backfill, and the constraints added to existing tables are NOT
-- VALID, so nothing is scanned.

CREATE TABLE greengateway.policy_evidence_runs (
    run_id text PRIMARY KEY CHECK (run_id ~ '^evr_[0-9a-f]{32}$'),
    owner_issuer text NOT NULL CHECK (octet_length(owner_issuer) <= 4096),
    owner_subject text NOT NULL CHECK (
        octet_length(owner_subject) BETWEEN 1 AND 4096
    ),
    idempotency_key text CHECK (
        idempotency_key IS NULL OR octet_length(idempotency_key) BETWEEN 1 AND 128
    ),
    candidate_kind text NOT NULL CHECK (candidate_kind IN ('publication', 'draft')),
    publication_version bigint CHECK (
        publication_version IS NULL OR publication_version >= 1
    ),
    draft_id text CHECK (draft_id IS NULL OR draft_id ~ '^pd_[0-9a-f]{32}$'),
    draft_revision bigint CHECK (draft_revision IS NULL OR draft_revision >= 1),
    policy_etag text NOT NULL CHECK (policy_etag ~ '^"sha256:[0-9a-f]{64}"$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    report_digest text NOT NULL CHECK (report_digest ~ '^sha256:[0-9a-f]{64}$'),
    complete boolean NOT NULL,
    tests_included boolean NOT NULL,
    simulation_included boolean NOT NULL,
    analysis_included boolean NOT NULL,
    replay_included boolean NOT NULL,
    package_schema_version text NOT NULL CHECK (
        octet_length(package_schema_version) BETWEEN 1 AND 64
    ),
    package_digest text NOT NULL CHECK (package_digest ~ '^sha256:[0-9a-f]{64}$'),
    resource_snapshot_digest text CHECK (
        resource_snapshot_digest IS NULL
        OR resource_snapshot_digest ~ '^sha256:[0-9a-f]{64}$'
    ),
    resource_snapshot_complete boolean,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    package bytea NOT NULL CHECK (octet_length(package) BETWEEN 1 AND 4194304),
    CHECK ((candidate_kind = 'publication') = (publication_version IS NOT NULL)),
    CHECK ((candidate_kind = 'draft') = (draft_id IS NOT NULL)),
    CHECK ((draft_id IS NULL) = (draft_revision IS NULL)),
    CHECK (expires_at > created_at),
    CONSTRAINT policy_evidence_runs_resource_snapshot_check CHECK (
        (resource_snapshot_complete IS NOT TRUE OR resource_snapshot_digest IS NOT NULL)
        AND (resource_snapshot_digest IS NULL OR resource_snapshot_complete IS NOT NULL)
    )
);

-- Retention: the expiry sweep and the bounded prune before each insert.
CREATE INDEX idx_ggw_policy_evidence_runs_expires_at
    ON greengateway.policy_evidence_runs(expires_at);

-- The deployment's oldest run and list order.
CREATE INDEX idx_ggw_policy_evidence_runs_created_at
    ON greengateway.policy_evidence_runs(created_at, run_id);

-- Resource-snapshot pins (issue #243, items 8 and 9). A pin is recorded
-- whole or not at all: completeness, the document and, on a draft, the
-- revision are non-NULL together, a digest needs a document, and a complete
-- snapshot always has a digest.
ALTER TABLE greengateway.policy_drafts
    ADD COLUMN resource_snapshot_digest text,
    ADD COLUMN resource_snapshot_complete boolean,
    ADD COLUMN resource_snapshot_json text,
    ADD COLUMN resource_snapshot_revision bigint;
ALTER TABLE greengateway.policy_drafts
    ADD CONSTRAINT policy_drafts_resource_snapshot_check CHECK (
        (resource_snapshot_complete IS NULL) = (resource_snapshot_json IS NULL)
        AND (resource_snapshot_revision IS NULL) = (resource_snapshot_json IS NULL)
        AND (resource_snapshot_digest IS NULL OR resource_snapshot_json IS NOT NULL)
        AND (resource_snapshot_complete IS NOT TRUE OR resource_snapshot_digest IS NOT NULL)
    ) NOT VALID,
    ADD CONSTRAINT policy_drafts_resource_snapshot_digest_check CHECK (
        resource_snapshot_digest ~ '^sha256:[0-9a-f]{64}$'
    ) NOT VALID,
    ADD CONSTRAINT policy_drafts_resource_snapshot_json_check CHECK (
        octet_length(resource_snapshot_json) BETWEEN 2 AND 16384
    ) NOT VALID,
    ADD CONSTRAINT policy_drafts_resource_snapshot_revision_check CHECK (
        resource_snapshot_revision >= 1
    ) NOT VALID;

ALTER TABLE greengateway.policy_replay_jobs
    ADD COLUMN resource_snapshot_digest text,
    ADD COLUMN resource_snapshot_complete boolean,
    ADD COLUMN resource_snapshot_json text;
ALTER TABLE greengateway.policy_replay_jobs
    ADD CONSTRAINT policy_replay_jobs_resource_snapshot_check CHECK (
        (resource_snapshot_complete IS NULL) = (resource_snapshot_json IS NULL)
        AND (resource_snapshot_digest IS NULL OR resource_snapshot_json IS NOT NULL)
        AND (resource_snapshot_complete IS NOT TRUE OR resource_snapshot_digest IS NOT NULL)
    ) NOT VALID,
    ADD CONSTRAINT policy_replay_jobs_resource_snapshot_digest_check CHECK (
        resource_snapshot_digest ~ '^sha256:[0-9a-f]{64}$'
    ) NOT VALID,
    ADD CONSTRAINT policy_replay_jobs_resource_snapshot_json_check CHECK (
        octet_length(resource_snapshot_json) BETWEEN 2 AND 16384
    ) NOT VALID;
