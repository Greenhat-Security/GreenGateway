# Policy drafts

Drafts are candidate policies kept on the server. The [Policy Studio](policy-studio.md) uses these routes.

## Routes

**Server-side policy drafts.** A draft is a candidate policy kept on the server, owned by the principal that saved it, and pinned to the live policy revision it was edited from. Saving, editing or deleting a draft changes no enforcement, writes no policy history and emits no `policy.changed`; a draft becomes the live policy only through its explicit publish operation.

Drafts are available wherever the policy API has an authority: in standalone mode they are kept in a `policy_drafts` table of the policy history database (`POLICY_HISTORY_SQLITE_PATH`, or the `<POLICY_FILE>.history.sqlite` default), and in cluster mode in `greengateway.policy_drafts` (PostgreSQL migration 22), shared by every replica. When no draft store is configured the draft routes answer `503` with reason `policy_drafts_unavailable`.

| Route | Permission | Preconditions | Result |
| --- | --- | --- | --- |
| `GET /v1{ADMIN_PREFIX}/policy/drafts` | `admin:policy:read` | -- | `200` with the caller's unexpired drafts, most recently written first, without their candidates, and the `limits` that apply |
| `POST /v1{ADMIN_PREFIX}/policy/drafts` | `admin:policy:write` | `If-Match`: the live policy ETag the draft is based on | `201` with the draft and its `ETag`. The body is a JSON object: `{"policy":{...}}` saves that candidate, `{}` saves a copy of the live policy |
| `GET /v1{ADMIN_PREFIX}/policy/drafts/{id}` | `admin:policy:read` | -- | `200` with the draft, its candidate and its `ETag` |
| `PATCH /v1{ADMIN_PREFIX}/policy/drafts/{id}` | `admin:policy:write` | `If-Match`: the draft's `ETag` | `200` with the new revision. The body names `policy` (a replacement candidate), `base_etag` (re-pin the draft to the live policy ETag, which must be the current one), or both |
| `DELETE /v1{ADMIN_PREFIX}/policy/drafts/{id}` | `admin:policy:write` | `If-Match`: the draft's `ETag` | `204`; an open or a published draft may be deleted |
| `POST /v1{ADMIN_PREFIX}/policy/drafts/{id}/publish` | `admin:policy:write` | `X-GreenGateway-Policy-Draft-ETag`: the draft's `ETag`; `If-Match`: the live policy ETag | `200` with the published policy and its new `ETag`, exactly as `PUT /v1{ADMIN_PREFIX}/policy` answers. The body is empty, `{}`, or `{"suggestion":{"id":"...","revision":N}}` to accept that discovery suggestion with the publication, which also needs `admin:suggestions:write`; any other body, unknown member, empty id or revision below `1` is `400`. Like every `POST`, the request still carries an allowed `Content-Type` ([`VALIDATION_ALLOWED_CONTENT_TYPES`](../configuration.md#validation_allowed_content_types)) |

A draft looks like this:

```json
{
  "draft_id": "pd_3f0c9b...",
  "revision": 2,
  "state": "open",
  "base_etag": "\"sha256:...\"",
  "candidate_etag": "\"sha256:...\"",
  "published_etag": null,
  "created_at": "2026-10-21T12:00:00Z",
  "updated_at": "2026-10-21T12:05:00Z",
  "expires_at": "2026-10-22T12:05:00Z",
  "resource_snapshot_digest": "sha256:...",
  "resource_freshness": { "status": "current", "reasons": [] },
  "policy": { "schema_version": "0.1.0", "...": "..." }
}
```

## Rules every route keeps

`draft_id` is `pd_` followed by 32 lowercase hexadecimal characters of operating-system randomness. `base_etag` is the live policy ETag the draft is pinned to, and `candidate_etag` the ETag the candidate would carry once published, both in the format `GET /v1{ADMIN_PREFIX}/policy` returns. `revision` starts at `1` and advances on every write.

A draft's `ETag` header is a strong entity tag over its identifier, revision and these ETags, so it changes on every write; clients copy it, they do not compute it. `resource_snapshot_digest` is the digest of the policy resource snapshot (see [Checking a policy](policy-api.md#checking-a-policy)) the candidate was validated against when it was last saved, and `resource_freshness` compares that snapshot with the resources live now, on every read; the `ETag` covers the draft as saved, not that comparison.

Responses carrying a draft or a listing send `Cache-Control: private, no-store`. The candidate is the policy document itself, so it is shown only to its owner; the listing omits it.

The rules every draft route keeps:

- **Owner scope.** A draft belongs to the canonical issuer and subject of the principal that created it. Every other principal, including the same subject from another issuer, gets `404` with reason `policy_draft_not_found` from every route, exactly as for a draft that does not exist, and an empty listing; policy permissions alone grant no access to another principal's drafts. The unpredictable identifier is defense in depth, not the authorization.
- **Bounds.** A draft expires 24 hours after its last write; publication does not extend it. An expired draft answers `410` with reason `policy_draft_expired` on every route, leaves the listing and the quota at once, and its row is deleted, at most 64 rows per request, when a draft is next created.

  A principal may hold 8 unexpired drafts (published ones included) and a deployment 128; beyond that `POST` answers `429` with reason `policy_draft_owner_quota_exceeded` or `policy_draft_deployment_quota_exceeded`. A candidate may serialize to at most 1 MiB, and its policy file -- pretty-printed, as its publication would write it -- may also hold at most 1 MiB (either over is `413`, reason `policy_draft_too_large`, judged before the other write checks), so a saved draft is never one its publication cannot write; the request body is still bounded by `MAX_BODY_SIZE` first. These are compile-time bounds in this release, reported under `limits` by the listing.

  Expiry is judged on the process clock in standalone mode and on database time in cluster mode.
- **Validated like a policy write.** A candidate is parsed and validated exactly as `PUT /v1{ADMIN_PREFIX}/policy` validates one, with the same responses: `400` with `{"valid":false,"errors":[...]}` for an invalid document, a proxy-dispatch reference this deployment cannot serve, or a document format its replicas do not serve (refused when the draft is saved rather than when it is published), and `409` for an `egress` change, which the policy API cannot apply.

  The candidate is read from the exact bytes of the `policy` member by the parser `PUT` reads its body with, so a v1 candidate is held to the same exact-source rules: a repeated member name anywhere in it, a number spelled through serde_json's private number tag, or more than 1 MiB is refused with the errors `PUT` gives the same document. A 0.x candidate keeps the 0.x reading, as on `PUT`.

  A refused candidate is not saved. A v1 candidate is saved in cluster mode as in standalone mode: whether every live replica reads format 1 is asked when the draft is published, which answers a refusal with the `409` or `503` a `PUT` of the same document gets.
- **Strong preconditions.** Every precondition must be exactly one strong entity tag: a list, `*`, or a weak tag is `400`. A missing live-policy `If-Match` is `428`; a missing draft ETag is `428` with reason `policy_draft_etag_required`, and a malformed one `400` with reason `policy_draft_etag_invalid`.

  A draft ETag that is no longer current is `412` with reason `policy_draft_etag_mismatch`, and a named live policy ETag (`If-Match` on create and publish, `base_etag` on `PATCH`) that is not current is `412` with reason `policy_etag_mismatch`. A `PATCH` naming neither field is `400` with reason `policy_draft_patch_empty`, and unknown fields are rejected: there is no force flag.

  Writes are compare-and-set on the draft's revision, so of two writers holding the same ETag exactly one succeeds and the other gets `412`.
- **Read-only uses.** A policy simulation, policy test run, policy analysis or replay job can name a draft as its candidate, by `draft_id` and the draft's current `ETag` ([Drafts and history versions](../policy-simulation.md#drafts-and-history-versions)). It is read under the same owner scope, refused with `412 policy_draft_stale` once it has changed and with `409 policy_draft_base_stale` when it is pinned to another base than the request's, and never written, rebased or extended.
- **No silent rebase.** A draft keeps the base it was created on until a `PATCH` names the current live ETag as `base_etag`. Its candidate is a whole document, so re-pinning it states that the candidate is still what should replace the policy now live, and publishing it then replaces any change made since the old base.
- **Pinned resources.** Every write of a draft (`POST`, `PATCH`, or a suggestion opened in it) records the resource snapshot its candidate was validated against. `resource_freshness.status` is `current` when nothing changed; `stale` with the `reasons` `gateway_build_changed`, `evaluator_changed`, `configuration_changed`, `egress_changed`, `tools_changed`, `connections_changed`, `resource_snapshot_schema_changed` or `resource_snapshot_incomplete`; and `unbound` with `binding_not_recorded` for a draft last saved by a release that recorded no snapshot. The cluster security revision alone never makes a draft stale.

  A draft whose resources changed is refused at publication until it is reviewed again: a `PATCH`, which may name only the current `base_etag`, validates it and records the current snapshot, and a publish request that names the current snapshot in `X-GreenGateway-Resource-Snapshot` says it was reviewed against that one.

## Publishing

Publication runs under the policy write lock and checks, in order: that the draft exists, belongs to the caller and has not expired (`404`, `410`); that it has not been published (`409`, reason `policy_draft_published`, with the `published_etag`); that the draft ETag is current (`412 policy_draft_etag_mismatch`); that the draft's `base_etag` is still the live policy ETag (`409`, reason `policy_draft_base_stale`, with `base_etag` and the current `policy_etag`) -- checked before `If-Match`, so the usual stale case, where both name the old revision, gets this reason; that `If-Match` names the live policy ETag (`412 policy_etag_mismatch`); and, when the request names no resource snapshot, that no resource the draft was validated against has changed since (`409`, reason `policy_draft_resources_stale`, with `resource_freshness` and the current `resource_snapshot`).

A snapshot that is only incomplete, and a draft with no recorded snapshot, are not refused there: neither could be cleared by saving again, or says that anything changed, and the cross-resource checks below run either way. It then validates the candidate again, against this binary and the configuration current now, and commits it through the same path as `PUT /v1{ADMIN_PREFIX}/policy`: the file write, reload, history row and `policy.changed` event in standalone mode, and the control-plane transaction, whose `If-Match` compare-and-swap still decides a race with another replica, in cluster mode. Its `diff_summary` (also stored in history) is `{"action":"policy_draft_published","draft_id":"...","draft_revision":N,"base_etag":"..."}`.

Every refusal writes nothing and keeps the draft. After the commit the draft is marked `published` with the new policy ETag as `published_etag` and accepts no further change, so a client that lost the publish response can read the draft to learn whether it committed. That mark is a second write, outside the policy commit: if it fails (the store is unavailable, or the owner changed the draft while it was being published), the response still reports the committed policy and carries `X-GreenGateway-Policy-Draft-Warning: policy_draft_state_not_recorded`, and the draft stays open on the base it was published over.

The commit moved the live ETag off that base, so publishing the draft again is refused with `policy_draft_base_stale` until its owner explicitly re-pins it; a client in that state learns whether its publication committed by comparing the live policy ETag with the draft's `candidate_etag`. (A candidate identical to its base changes nothing whether or not it is published again.)

**Acknowledging a draft's risks.** For a valid candidate that carries risks, `POST /v1{ADMIN_PREFIX}/policy/validate` also returns `risk_acknowledgement`: `candidate_etag`, `base_etag` (the live policy it would replace), `resource_snapshot_digest`, `risks` (each `code` and `pointer`, sorted), `publisher` (a digest of the caller's issuer and subject) and `issued_at`. Publishing that candidate from a draft needs the object sent back unchanged, as `{"risk_acknowledgement":{...}}` in the publish body (beside `suggestion`, when there is one).

Publication computes each member again, under the policy write lock and on the resources current then. Without one the answer is `409` with reason `policy_risks_unacknowledged` and the `risks`. One that differs in any member, that was issued more than 15 minutes ago (or more than one minute ahead of this replica's clock), or that is sent for a candidate without risks is `409` with reason `policy_risk_acknowledgement_stale`, the `risks` and, in `stale`, the names of the members that do not match. Neither writes anything, and neither returns an acknowledgement to send: the way on is to validate again and review. There is no force flag.

The checks that block publication run first, and the required test suite after. An acknowledgement records that the publisher was shown these risks; it is not a credential, is not signed and is not stored, and grants nothing that `admin:policy:write` does not.

The requirement covers draft publication only, with or without a suggestion: `PUT /v1{ADMIN_PREFIX}/policy`, rollback, the rule-management routes and suggestion acceptance without a draft record the risks in `policy.changed` and ask for nothing, so a rollback is never held up by one.

**Publishing a draft that holds a suggestion's rule.** A publication whose body is `{"suggestion":{"id":"...","revision":N}}` is also that discovery suggestion's acceptance (issue #243). It needs `admin:suggestions:write` as well as `admin:policy:write`, decided once the body is read and before any store is (`403` otherwise), and a discovery store (`404` as on the suggestion routes otherwise). It takes the suggestion lifecycle lock before the policy write lock, so pending standalone acceptances are settled first and no accept or dismiss of the suggestion can interleave.

After the draft checks above, the suggestion is checked exactly as `.../accept` checks it: a suggestion that is not `open` at revision `N` is `409` with reason `suggestion_stale` and the row as it stands; one that is unknown is `404`; an unbound baseline or a target current routing cannot describe as a direct rule is `409` with accept's message. Then the candidate is validated, and it must hold the rule the suggestion proposes, with `dispatch` recomputed from current routing and a signal-derived `deny` taken as the `shadow` a review draft holds, under any `id`, its method and principal lists compared as sets; otherwise the answer is `409` with reason `suggestion_rule_absent`.

A `shadow` proposal held as `deny` is accepted as the operator's explicit edit and recorded as `operator_edit: "shadow_enforced_as_deny"`; any other change to the rule means the draft no longer holds the proposal. The candidate and the suggestion's move to `accepted` then commit as one acceptance: in cluster mode one PostgreSQL transaction that locks the suggestion row, re-checks it open at revision `N`, commits the candidate under the `If-Match` compare-and-swap and transitions the suggestion, so a dismissal or acceptance committed first on any replica makes this publication `409 suggestion_stale` with nothing written; in standalone mode the durable intent sequence described under accept.

The change evidence names `policy.suggestion.accept`, and the `diff_summary` (stored in history) adds `"suggestion":{"id":"...","revision":N,"rule_id":"...","position":P,"operator_edit":null}`, as does the publication's `policy.draft_published` event; the suggestion's `suggestion.lifecycle_changed` is emitted beside it. A retry after a lost response writes nothing: the published draft is `409 policy_draft_published`, or `409 policy_draft_base_stale` when its mark could not be recorded, and the suggestion is already `accepted`.

Draft changes emit `policy.draft_changed` with `action` (`created`, `updated` or `deleted`), `draft_id`, `revision`, `base_etag`, `candidate_etag`, `rebased` and `resource_snapshot_digest` (`null` when the snapshot has none). A publication emits `policy.draft_published` with `draft_id`, `draft_revision`, `base_etag`, `candidate_etag`, the new `policy_etag` and `draft_state_recorded`, in addition to the commit's `policy.changed`.

A refused publication of a draft the caller holds emits `policy.draft_publish_refused` with `draft_id`, `draft_revision`, `reason` (`policy_draft_published`, `policy_draft_etag_mismatch`, `policy_draft_base_stale`, `policy_etag_mismatch`, `policy_draft_resources_stale`, or `policy_draft_candidate_invalid` when the candidate no longer validates, and for a publication bound to a suggestion `suggestion_stale`, `suggestion_not_found`, `suggestion_not_identity_bound`, `suggestion_routing_unsafe`, `suggestion_unavailable`, `suggestion_rule_absent` or `suggestion_acceptance_unrecorded`), `base_etag`, `candidate_etag` and `current_policy_etag` when it was read. That includes a publication the commit itself refuses and writes nothing for: `policy_resources_refused` when the cross-resource checks or the risk acknowledgement refuse it (see below; the `policy.publication_refused` event beside it names the code), `policy_etag_mismatch` when the authority's compare-and-swap finds another writer got there first (another replica, in cluster mode), `policy_draft_candidate_invalid` for a document format cluster mode cannot commit, `policy_operation_refused` when the cluster's operation gate does not admit the document (a role `description` while a live member cannot read one, which the gate also audits as `cluster.operation_refused`, or no roster to ask), and `policy_commit_failed` when the authority could not write it.

A publication whose commit was written but whose later step failed (the policy file reload in standalone mode, or installing the committed revision on this replica) is not a refusal and does not emit one. None of these events carries the candidate or any policy content. They are emitted through the audit pipeline after the change commits, like `policy.changed`.

Publication also runs the cross-resource checks every policy write runs (see [Checking a policy](policy-api.md#checking-a-policy)) against the resources current at publish time: a lockout is refused with `400` and audited as `policy.publication_refused` (with `action` `policy_draft_published` and the blocking `codes`) and as `policy.draft_publish_refused` with reason `policy_resources_refused`, and a publish request may send the `resource_snapshot.digest` its candidate was reviewed against in `X-GreenGateway-Resource-Snapshot`, so that a change to those resources since is refused with `409 resource_snapshot_stale`, audited the same way (the `policy.publication_refused` code is `resource_snapshot_stale`); a repeated or non-ASCII header is answered `400` before the draft is read, like a malformed precondition.

With `POLICY_TESTS_REQUIRED=true` publication also runs the [stored policy test suite](../policy-tests.md#requiring-the-stored-suite-before-activation) against the draft's candidate after those checks: a suite that is missing or does not pass refuses it with `422 policy_tests_required_failed` (`503 policy_tests_unavailable` when the suite store cannot be read), audited as `policy.publication_refused` and as `policy.draft_publish_refused` with that reason, and the draft is kept. Drafts are not imported by `gateway import-standalone`.
