-- Migration 39: a second person's approval of a policy change, names for
-- service tokens, and an index for finding audit events by request ID.
--
-- Policy approvals. With POLICY_APPROVAL_REQUIRED=true a policy change is
-- committed only when a second person has approved exactly that change. A row
-- is one request for that approval. It is not enforcement and not the policy:
-- nothing here advances the security revision or writes the outbox, and the
-- approved document still commits through the ordinary policy control-plane
-- transaction (migration 4) under its own compare-and-swap.
--
-- - approval_id is "pa_" and 32 lowercase hex characters of operating-system
--   randomness.
-- - requested_by_* and decided_by_* are a signed-in person's canonical issuer
--   and subject, bounded as authentication bounds them. A service token or a
--   client certificate can neither ask nor approve, so an issuer is always
--   present. The table refuses an approval by the person who asked for it:
--   the rule the setting exists for holds for every writer of this table.
-- - An approval is for one replacement: base_etag is the live policy it was
--   asked against and candidate_etag the document that would replace it. Any
--   other policy change moves the live ETag, so an approval never carries
--   over to a policy its approver did not see.
-- - candidate_json is the validated document as the gateway serialized it, at
--   most 1 MiB. Readers re-validate it and require it to reproduce
--   candidate_etag.
-- - action is the kind of change that asked ("policy_draft_published",
--   "rolled_back"), for people to read.
-- - state moves pending -> approved -> published, or to rejected or
--   withdrawn. 'published' is set before the policy commit and put back to
--   'approved' only when that commit wrote nothing, so one approval admits at
--   most one commit.
-- - Times are database time (ha-state-model.md section 2 rule 5). A request
--   lapses 72 hours after it was made, whatever its state.
-- - Quotas (16 open requests per person, 128 per deployment) are counted
--   inside the inserting transaction under a transaction-scoped advisory
--   lock, which also prunes lapsed rows and all but the 64 newest closed
--   ones. The lasting record of a decision is its audit event.
--
-- Service-token names. name is the operator's label for a token, 1 to 100
-- characters (at most 400 bytes of UTF-8), NULL for a token issued without
-- one and for every token that already exists. It is not unique and
-- authentication never reads it.
--
-- Audit request IDs. GET /audit can filter on request_id. Without the index
-- that filter reads the whole table. A row stored by an older release may hold
-- a request ID too long to index, so the index covers IDs of at most 128
-- bytes and the query carries the same condition.

CREATE TABLE greengateway.policy_approvals (
    approval_id text PRIMARY KEY CHECK (approval_id ~ '^pa_[0-9a-f]{32}$'),
    state text NOT NULL CHECK (
        state IN ('pending', 'approved', 'rejected', 'withdrawn', 'published')
    ),
    requested_by_issuer text NOT NULL CHECK (
        octet_length(requested_by_issuer) BETWEEN 1 AND 4096
    ),
    requested_by_subject text NOT NULL CHECK (
        octet_length(requested_by_subject) BETWEEN 1 AND 4096
    ),
    action text NOT NULL CHECK (octet_length(action) BETWEEN 1 AND 64),
    base_etag text NOT NULL CHECK (base_etag ~ '^"sha256:[0-9a-f]{64}"$'),
    candidate_etag text NOT NULL CHECK (
        candidate_etag ~ '^"sha256:[0-9a-f]{64}"$'
    ),
    decided_by_issuer text CHECK (
        octet_length(decided_by_issuer) BETWEEN 1 AND 4096
    ),
    decided_by_subject text CHECK (
        octet_length(decided_by_subject) BETWEEN 1 AND 4096
    ),
    decided_at timestamptz,
    published_at timestamptz,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    candidate_json text NOT NULL CHECK (octet_length(candidate_json) <= 1048576),
    CHECK (expires_at > created_at),
    CHECK (
        (state = 'pending') = (decided_by_subject IS NULL)
        AND (decided_by_issuer IS NULL) = (decided_by_subject IS NULL)
        AND (decided_at IS NULL) = (decided_by_subject IS NULL)
    ),
    CHECK ((state = 'published') = (published_at IS NOT NULL)),
    CONSTRAINT policy_approvals_second_person_check CHECK (
        state NOT IN ('approved', 'published')
        OR decided_by_issuer <> requested_by_issuer
        OR decided_by_subject <> requested_by_subject
    )
);

CREATE INDEX idx_ggw_policy_approvals_expires_at
    ON greengateway.policy_approvals(expires_at);

ALTER TABLE greengateway.service_tokens
    ADD COLUMN name text CHECK (octet_length(name) BETWEEN 1 AND 400);

CREATE INDEX idx_ggw_audit_request_id
    ON greengateway.audit_events(request_id)
    WHERE octet_length(request_id) <= 128;
