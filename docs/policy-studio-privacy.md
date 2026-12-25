# Policy Studio privacy

This page says, for each kind of data Policy Studio handles, what the gateway
keeps (where, and for how long, or that nothing expires it), what it shows
(the projection a reader receives), and what it leaves out. It is a status
view of main: the decisions of record are in
[ADR-0004](adr/0004-policy-studio-authority-and-evidence.md), and the
detailed rules stay in the documents each section links to. Each section ends
with the tests that check its statements; a statement no test checks says so,
and the [last section](#not-covered-by-tests) collects them. The
[threat summary](policy-studio-threats.md) and the
[verification ledger](testing/issue-243-verification.md) (rows V-REPLAY-06
and V-REPLAY-07 for permissions and canaries) give the wider picture.

"Standalone" is a gateway with `STATE_BACKEND=sqlite`; "cluster" is one with
PostgreSQL state. The policy history database is `POLICY_HISTORY_SQLITE_PATH`,
by default `<POLICY_FILE>.history.sqlite`
([configuration](configuration.md#policy_history_sqlite_path)).

## Ad hoc simulation inputs and test-run reports

Simulations (`POST .../policy/simulations`, [docs](policy-simulation.md)) and
test runs (`POST .../policy/tests/runs`, [docs](policy-tests.md#running-a-suite))
with an inline suite or an inline candidate.

**Retained**
- No store: the cases, the inline candidate and the result exist only in the
  evaluator's memory for the request, and the answer is `Cache-Control:
  no-store`.
- One audit event per completed request, `policy.simulation_run` or
  `policy.tests_run`, kept as [audit events](#audit-events-about-studio-actions)
  are. It holds digests, counts, ETags and versions, and whether the
  resource snapshot was complete with its digest, never its components or
  freshness ([simulation audit](policy-simulation.md#audit),
  [test-run audit](policy-tests.md#audit)).

**Projected**
- The result or report: decisions, codes, counts and digests, with
  `resource_snapshot` (the gateway build and evaluator versions, and the
  digests of the configuration, egress controls, tools and Connections the
  cases were judged against) and `resource_freshness` (`current` or `stale`
  with stable reason codes). A simulation result and a test report repeat no
  fixture value (paths, subjects, roles of hypothetical callers).

**Excluded**
- Credential-named members of a test case or a simulation case are refused
  as `forbidden_field` without echoing the value (`FORBIDDEN_MEMBERS` in
  `gateway/src/policy_testing/suite.rs`; simulation cases are parsed by the
  same `parse_case_list` and `check_members`, from
  `gateway/src/policy_simulation/request.rs`).
- The live policy is not written by judging a candidate.
- That no inline suite or candidate reaches any store is a property of the
  code paths, not a test: the tests check the live policy and the audit
  record, not every store.

**Verified by:** `gateway/src/policy_simulation/tests.rs#results_never_repeat_a_fixture_value`; `gateway/src/policy_testing/tests.rs#reports_are_deterministic_and_carry_no_fixture_values`; `gateway/src/admin_policy_simulations_tests.rs#an_inline_candidate_is_validated_like_a_policy_write_and_never_stored`; `gateway/src/admin_policy_simulations_tests.rs#a_simulation_explains_both_projections_and_audits_digests_and_counts_only`; `gateway/src/admin_policy_test_runs_tests.rs#a_candidate_is_judged_without_being_written`; `gateway/src/admin_policy_test_runs_tests.rs#a_passing_run_answers_the_report_and_audits_digests_and_counts_only`; `gateway/src/policy_testing/tests.rs#credentials_have_no_field_and_naming_one_is_refused_without_echoing_it`; `gateway/src/policy_simulation/tests.rs#cases_are_test_cases_without_an_expectation`; `gateway/src/policy_simulation/tests.rs#schema_dispatch_is_exact_and_unknown_or_credential_members_are_refused`; `gateway/src/admin_policy_simulations_tests.rs#a_simulation_reports_the_resource_snapshot_it_was_evaluated_against`; `gateway/src/admin_policy_test_runs_tests.rs#a_run_reports_the_resource_snapshot_in_every_format`

## Stored test suites (all versions)

The suite stored beside the policy
([docs](policy-tests.md#storing-a-suite-beside-the-policy)).

**Retained**
- Every version, each an immutable row: standalone in the
  `policy_test_suite_versions` table of the policy history database, cluster
  in `greengateway.policy_test_suite_versions`. Each version is at most
  `MAX_POLICY_TEST_SUITE_BYTES` (2 MiB, `gateway/src/storage/policy_tests.rs`).
- No automatic expiry: neither `gateway/src/storage/policy_tests.rs` nor
  `gateway/src/storage/postgres_policy_tests.rs` has a delete or prune path.
- Values of allowed members (paths, query values, headers a condition may
  read, tool arguments, claims, subjects) are stored exactly as written and
  are never scanned for secrets.

**Projected**
- `GET .../policy/tests` returns the newest version, its cases included, to a
  principal holding `admin:policy:read` and `admin:policy:simulate`.
- `policy.tests_changed` carries the version, digests and case counts by kind,
  never a case.

**Excluded**
- Credential-named members (`forbidden_field`).

**Verified by:** `gateway/src/admin_policy_tests_tests.rs#the_body_is_bounded_and_parsed_strictly`; `gateway/src/admin_policy_tests_tests.rs#reads_need_read_and_simulate_and_writes_need_write`; `gateway/src/admin_policy_tests_tests.rs#writes_are_audited_by_digest_and_counts_only`; `gateway/src/policy_testing/tests.rs#credentials_have_no_field_and_naming_one_is_refused_without_echoing_it`

## Server-side drafts

Candidate policies saved on the server
([policy drafts](reference/policy-drafts-api.md)).

**Retained**
- The candidate policy, its owner (canonical issuer and subject), revision and
  base ETag, and the resource snapshot it was last validated against (digests,
  versions and the Connection collection ETag, no names or values): standalone
  in the `policy_drafts` table of the policy history database, cluster in
  `greengateway.policy_drafts`.
- 24 hours after the last write (`POLICY_DRAFT_TTL_SECS` in
  `gateway/src/storage/policy_drafts.rs`, a compile-time ceiling, not
  configuration); publication does not extend it. An expired draft answers
  `410` at once, but its row stays until it is deleted, at most 64 rows at a
  time, when a draft is next created.
- At most 8 unexpired drafts per owner and 128 per deployment.

**Projected**
- Only the owner reads, lists, edits or publishes a draft; every other
  principal gets `404`.
- `policy.draft_changed`, `policy.draft_published` and
  `policy.draft_publish_refused` carry ids, revisions, ETags and reason codes,
  and `policy.draft_changed` the resource snapshot digest.

**Excluded**
- Draft audit events carry no policy content (documented in
  [policy drafts](reference/policy-drafts-api.md#publishing); no test asserts its absence
  from every draft event).

**Verified by:** `gateway/src/admin_policy_drafts_tests.rs#an_expired_draft_is_gone_for_every_route`; `gateway/src/admin_policy_drafts_tests.rs#policy_drafts_belong_to_their_owner_alone`; `gateway/src/admin_policy_drafts_tests.rs#an_owner_holds_a_bounded_number_of_drafts_and_deleting_frees_one`; `gateway/src/storage/contract_tests.rs#sqlite_policy_drafts_share_the_history_database_and_survive_reopen`

## Requests for approval

Policy changes held for a second person when
[`POLICY_APPROVAL_REQUIRED`](configuration.md#policy_approval_required) is on.

**Retained**
- The candidate policy, its ETag and the live ETag it was asked against, the
  kind of change, and the canonical issuer and subject of who asked and who
  decided: standalone in the `policy_approvals` table of the policy history
  database, cluster in `greengateway.policy_approvals`.
- 72 hours from when it was asked for, whatever its state. A lapsed request
  answers `404` at once; its row stays until a later request is filed.
- At most 16 open requests per person and 128 per deployment, each candidate
  at most 1 MiB.

**Projected**
- Everyone with `admin:policy:read` reads every request, its candidate and
  both people, because whoever approves has to see what they approve.
- `policy.approval_requested`, `policy.approval_approved`,
  `policy.approval_rejected` and `policy.approval_withdrawn` carry the request
  ID, the person who asked, the kind of change and both ETags.

**Excluded**
- Those audit events carry no policy content.

**Verified by:** `gateway/src/admin_policy_approvals_tests.rs#every_publication_path_waits_for_a_second_person`; `gateway/src/admin_policy_approvals_tests.rs#only_an_approved_and_current_request_is_published`; `gateway/src/storage/contract_tests.rs#sqlite_policy_approval_store_satisfies_the_contract`

## Live policy and version history

**Retained**
- Every committed policy version as a full snapshot with its actor
  (`actor_user_id`, served as `actor`), time and diff summary: standalone in
  the `policy_versions` table of the policy history database, cluster as the
  immutable documents of `greengateway.policy_documents`.
- No automatic expiry: neither the `policy_versions` table and its SQL in
  `gateway/src/rbac/policy_history.rs` nor the repository adapter in
  `gateway/src/storage/policy_history.rs` has a delete or prune path, and no code in `gateway/src/storage` deletes from
  `greengateway.policy_documents`. History is the rollback source.

**Projected**
- `GET .../policy/history` (`admin:policy:read`) pages versions with their
  actor; rollback restores a snapshot.
- Evidence reports name a publication by version, ETag and digests only.

**Excluded**
- The bytes a policy was submitted as: history keeps the normalized document,
  so no original source digest exists to report (owner ruling 6,
  [item 20 close-out](https://github.com/Greenhat-Security/GreenGateway/issues/243#issuecomment-7361411666)).

**Verified by:** `gateway/src/admin_policy_app_tests.rs#policy_history_records_every_policy_mutation_path_once`; `gateway/src/admin_policy_app_tests.rs#policy_history_list_paginates_and_requires_read_permission`; `gateway/src/admin_policy_app_tests.rs#policy_rollback_restores_snapshot_appends_history_and_requires_write_permission`

## Replay jobs and results

Impact replays over retained audit records
([docs](policy-replay.md#replay-jobs)).

**Retained**
- Standalone journal, in the policy history database
  ([standalone job recovery](policy-replay.md#standalone-job-recovery)): the
  job's owner and retry key as digests, the request digest, cutoff, window,
  policy bindings and versions, the policy resource snapshot (versions and
  digests), and the aggregate result.
- Cluster rows of `greengateway.policy_replay_jobs`
  ([cluster jobs](policy-replay.md#cluster-jobs)): the admitting request's
  audit envelope (actor, request id, client address), both pinned policy
  documents, the policy resource snapshot and the checkpoints, for at most 75 minutes after the job
  finishes.
- A result is kept 15 minutes after completion
  (`POLICY_REPLAY_RESULT_TTL` in `gateway/src/admin_policy_replays.rs`), then
  the job answers `expired` for up to a further hour
  (`POLICY_REPLAY_EXPIRED_RETENTION`). The owner can delete a finished job.

**Projected**
- The result counts records by codes from closed sets and by policy element
  ([privacy projection](policy-replay.md#privacy-projection)). Only the
  principal that started a job reads it, and starting one needs
  `admin:audit:read` beside the policy permissions.

**Excluded**
- Raw audit records, source addresses, subjects, paths, hosts, roles and
  record values from the result.
- The raw retry key and owner from the standalone journal.
- Raw events, credentials and policy documents from the standalone journal
  (documented; the test checks the retry key and owner only).

**Verified by:** `gateway/src/policy_replay/job_tests.rs#a_result_never_repeats_a_record_value`; `gateway/src/admin_policy_replays_tests.rs#startup_interrupts_a_crashed_job_and_keeps_owner_and_retry_binding`; `gateway/src/admin_policy_replays_tests.rs#finished_results_are_bounded_per_principal_and_expire`; `gateway/src/admin_policy_replays_tests.rs#startup_retains_completed_results_until_their_original_expiry`; `gateway/src/admin_policy_replays_tests.rs#a_job_is_served_only_to_the_principal_that_started_it`; `gateway/src/admin_policy_replays_tests.rs#a_replay_needs_authentication_policy_read_simulate_and_audit_read`

## Decision facts on audit records

The `policy-decision.v1` facts the gateway writes on its request and tool
audit records ([decision facts](policy-replay.md#decision-facts)).

**Retained**
- With the audit record they belong to, for as long as that record is kept
  (see [audit events](#audit-events-about-studio-actions) for the retention
  settings): the policy's ETag, semantic digest, element positions and ids,
  evaluator versions, a bit set and closed codes.

**Projected**
- A replay compares them and counts records by provenance code; it never
  copies them into a result.

**Excluded**
- Source address, request id, user agent, email, subject, issuer, role,
  organization, header, query value, body, tool argument, path, host, route,
  upstream and error: the bit set says whether an input was present, never
  what it was. Whatever personal data a record already carries stays in its
  own members.

**Verified by:** `gateway/src/policy_replay/live_tests.rs#live_decision_facts_repeat_no_request_value`; `gateway/src/policy_replay/job_tests.rs#a_result_never_repeats_a_record_value`

## Audit events about Studio actions

`policy.draft_changed`, `policy.draft_published`,
`policy.draft_publish_refused`, `policy.suggestion_drafted`,
`policy.simulation_run`, `policy.tests_run`, `policy.tests_changed`,
`policy.replay_started`, `policy.replay_completed`,
`policy.replay_cancelled`, `policy.replay_failed`,
`policy.replay_interrupted`, `policy.analysis_run`,
`policy.analysis_suppression_created`,
`policy.analysis_suppression_refused`,
`policy.analysis_suppression_withdrawn`, `policy.evidence_exported`,
`policy.evidence_retrieved` and `policy.publication_refused` (a policy
write, draft publication included, that the cross-resource checks, the
required suite, a stale resource snapshot or a missing or stale risk
acknowledgement refused; it carries the action,
codes, the replaced policy's ETag and the resource snapshot digest, and, for a
required-suite refusal, the suite's status, version, ETag and summary counts)
(`gateway/src/audit/event.rs`), with the
`policy.changed` a publication commits.

**Retained**
- Each event with the acting principal and the request envelope. Events are
  always written to stdout and, when set, to `AUDIT_LOG_FILE`; what happens to
  them there is the operator's. The SQLite audit store is pruned only when
  [`AUDIT_SQLITE_RETENTION_DAYS`](configuration.md#audit_sqlite_retention_days)
  is set, and the PostgreSQL store only when
  [`AUDIT_POSTGRES_RETENTION_DAYS`](configuration.md#audit_postgres_retention_days)
  is; the default of both is empty, which disables pruning, so by default
  these events have no automatic expiry.

**Projected**
- Ids, ETags, digests, versions, counts and stable codes, as each feature's
  Audit section lists.

**Excluded**
- Suppression reasons and finding fingerprints from the suppression and
  analysis events.
- Cases and fixture values from `policy.tests_changed`.
- For the other events the feature documents say they carry no case, fixture
  value, record or policy content, but their tests assert the members the
  events carry, not the absence of every value: audit records are outside the
  canary tests (see [not covered by tests](#not-covered-by-tests)).

**Verified by:** `gateway/src/admin_policy_analysis_suppressions_tests.rs#a_suppression_hides_nothing_once_it_ends_and_is_reported_throughout`; `gateway/src/admin_policy_analyses_tests.rs#analyzing_the_active_policy_reports_findings_applies_nothing_and_audits_counts_only`; `gateway/src/admin_policy_tests_tests.rs#writes_are_audited_by_digest_and_counts_only`; `gateway/src/admin_policy_replays_tests.rs#a_replay_job_runs_to_an_aggregate_deterministic_result_and_audits_its_lifecycle`

## Analysis suppressions

([docs](policy-analysis.md#storage-and-bounds))

**Retained**
- Each suppression's fingerprint, finding code, free-text reason, creator
  (`created_by`), times and binding: standalone in the
  `policy_analysis_suppressions` table of the policy history database,
  cluster in `greengateway.policy_analysis_suppressions`.
- A suppression ends at its expiry, at most 90 days after creation, or when
  withdrawn, but its row is not deleted then: it stays listed until a create
  needs its room. At most 256 rows exist; the earliest-ended goes first. There
  is no time-based deletion.

**Projected**
- The listing returns every retained suppression, ended ones included, with
  its reason and creator; an analysis shows the reason and expiry of the
  suppression that decided a finding.

**Excluded**
- The reason and the fingerprint from every suppression audit event and from
  `policy.analysis_run`.
- The reason from evidence packages, and from the logs and metrics of the
  evidence routes.

**Verified by:** `gateway/src/admin_policy_analysis_suppressions_tests.rs#a_suppression_hides_nothing_once_it_ends_and_is_reported_throughout`; `gateway/src/admin_policy_analysis_suppressions_tests.rs#suppressions_need_authentication_and_their_permissions`; `gateway/src/admin_policy_evidence_tests.rs#an_analysed_package_keeps_the_suppression_reason_out_of_logs_and_metrics`

## Evidence packages and stored runs

([privacy](policy-evidence.md#privacy), [audit](policy-evidence.md#audit),
[stored runs](policy-evidence.md#fetching-a-stored-run))

**Retained**
- Every package served is stored as a frozen run owned by the caller's
  canonical issuer and subject: the exact package bytes, the candidate it
  describes, its digests, completeness and which sections it holds.
  Standalone in the policy history database, cluster in
  `greengateway.policy_evidence_runs`.
- One hour (`POLICY_EVIDENCE_RUN_TTL_SECS`), at most 8 unexpired runs per
  owner (`MAX_POLICY_EVIDENCE_RUNS_PER_OWNER`) and 32 per deployment
  (`MAX_POLICY_EVIDENCE_RUNS`), all in
  `gateway/src/storage/policy_evidence_runs.rs`. An expired run answers `410`
  until a prune at the next insert or the sweeper deletes its row, then
  `404`.
- There is no delete route and no retry key: a request carrying an
  idempotency key is refused and stores nothing.
- A cap race or a store failure after the audit event can leave a
  `policy.evidence_exported` event whose run was never stored; no package is
  released for it.

**Projected**
- The `policy-evidence-aggregate.v1` profile: digests, ETags, versions,
  codes, counts and identifiers. The list (`GET .../policy/evidence`) shows the
  caller's own unexpired runs as metadata and is not audited; a fetch that
  serves a package records `policy.evidence_retrieved`. Every package and list
  answer is `Cache-Control: no-store`.
- An attestation (`POST .../policy/evidence/{id}/attestation`) repeats the
  package's digests, manifest, ETag and completeness and adds the public signing
  key and the signing time. It is not stored; `policy.evidence_attested` records
  the run, its digests and the public key's ID, never the key's alias.

**Excluded**
- Policy content, fixture values, audit records, replay samples, actor
  identity, request ids, source addresses, user agents, suppression reasons
  and free-text error detail from the package.
- From the stored run: the actor envelope, request id, source address, user
  agent, token and candidate document; the run table has no column for them.
- Files: the evidence path writes none of its own beyond its stores.
- Canary values planted in requests, suites, cases, retained records and a
  suppression reason, from the package, the list, refusals, and the tracing
  logs and metrics of the runtime threads.

**Verified by:** `gateway/src/policy_evidence/tests.rs#a_report_repeats_no_fixture_value`; `gateway/src/policy_evidence/tests.rs#the_evidence_path_writes_no_file_of_its_own`; `gateway/src/admin_policy_evidence_tests.rs#the_evidence_routes_keep_every_canary_out_of_logs_and_metrics`; `gateway/src/admin_policy_evidence_tests.rs#refused_evidence_requests_keep_every_canary_out_of_logs_and_metrics`; `gateway/src/admin_policy_evidence_tests.rs#an_idempotency_key_is_refused_and_stores_nothing`; `gateway/src/admin_policy_evidence_runs_tests.rs#an_expired_run_is_gone_and_never_served`; `gateway/src/admin_policy_evidence_runs_tests.rs#the_sweeper_deletes_expired_runs_and_stops_with_the_lifecycle`; `gateway/src/admin_policy_evidence_runs_tests.rs#the_list_holds_only_the_callers_unexpired_runs_newest_first`; `gateway/src/admin_policy_evidence_runs_tests.rs#listing_is_not_audited_and_every_answer_is_no_store`; `gateway/src/admin_policy_evidence_runs_tests.rs#a_store_refusal_after_the_audit_event_withholds_the_package`

## Audit-derived detail (rule hits, shadow review, preview)

The rule hit counts, the shadow review and the rule preview, which read
retained audit records ([policy admin API](reference/policy-api.md#previews-hits-and-tests)).

**Retained**
- Nothing of their own. The preview evaluates its candidate rule without
  persisting it (documented, not tested). Hit counts and the shadow review
  read the SQLite audit store and answer `503 audit_evidence_unavailable`
  without it, and always in cluster mode.

**Projected**
- Hit counts: one count per rule (`admin:policy:read`).
- Shadow review: each shadow rule's would-deny count, the distinct principals
  it would have denied (user ID, issuer, authentication mode and roles) and
  sample `authz.would_deny` events (event id, time, method, path and the
  recorded actor, which can carry an email); it needs `admin:audit:read` as
  well as `admin:policy:read` (`ShadowRuleAffectedPrincipal` and
  `ShadowRuleWouldDenySample` in `gateway/src/audit/query.rs`).
- Preview: match and scan counts and up to 100 sample observations; it needs
  the same two permissions.

**Excluded**
- These answers carry identities and samples by design; nothing is withheld
  from a reader holding both permissions beyond the bounds above.

**Verified by:** `gateway/src/admin_policy_app_tests.rs#policy_rule_hits_count_real_rbac_observation_events`; `gateway/src/admin_policy_app_tests.rs#policy_rule_shadow_review_requires_audit_read_permission`; `gateway/src/admin_policy_app_tests.rs#policy_rule_shadow_review_checks_audit_read_before_evidence_availability`; `gateway/src/admin_policy_app_tests.rs#policy_rule_preview_requires_audit_read_permission`; `gateway/src/admin_policy_app_tests.rs#policy_rule_preview_requires_policy_read_permission`

## The browser

The admin UI's Policy Studio pages.

**Retained**
- Page memory only, for cases, results, replay jobs and unsaved draft text;
  leaving the Studio with cases asks first.
- Browser storage holds two admin UI keys: the theme (`admin-ui/src/App.tsx`)
  and, after 2.0.0-rc.3, whether the Studio shows all tools
  (`admin-ui/src/views/PolicyStudioView.tsx`).
  `admin-ui/src/lib/auth.ts` only removes a legacy token key.
- A downloaded evidence package is a file wherever the browser saves it,
  outside the gateway's control. It is the only download the admin UI offers
  (`admin-ui/src/views/policy-studio/workbench/EvidencePanel.tsx`).

**Projected**
- What the gateway answers, as the sections above describe.

**Excluded**
- Cases, hypothetical callers, results, drafts and stored packages from
  browser storage and URLs.
- The clipboard: no admin UI source reads or writes it (a source scan, not a
  runtime test).

**Verified by:** `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#keeps stored packages out of browser storage`; `admin-ui/src/views/PolicyStudioView.test.tsx#asks before leaving with unsaved edits and keeps the draft out of browser storage`; `admin-ui/tests/policy-studio-live.spec.ts#keeps hypothetical callers, cases and results out of URLs and browser storage`; `admin-ui/src/lib/clipboardPolicy.test.ts#no admin UI source reads or writes the clipboard`

## Not covered by tests

No test shows the following are free of Studio data. The first group is the
owner's list from the
[item 20 close-out](https://github.com/Greenhat-Security/GreenGateway/issues/243#issuecomment-7361411666);
the rest were found while writing this page.

- Audit records, which name the actor by design; the canary tests do not read
  them.
- SQLite's own journal files.
- `log`-crate records and the audit writer thread.
- The sweeper's delete path.
- Analytics, the clipboard beyond the source scan, and screenshots.
- The egress-host canary is parsed but never reaches a host decision.
- The canary tests run with authentication disabled, so the credential and
  cookie canaries reach only the layers behind it.
- No test asserts that an inline suite or candidate reaches no store, or that
  the rule preview persists nothing.
- No test asserts the absence of raw events, credentials or policy documents
  from the standalone replay journal beyond the retry key and owner.
- No test asserts that draft, simulation, test-run, replay or evidence audit
  events carry no fixture value or policy content.
- Values of allowed stored-suite members are never scanned for secrets; a
  secret written into one is kept, with every version, without expiry.
