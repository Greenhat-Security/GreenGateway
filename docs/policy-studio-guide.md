# Policy Studio operator guide

This guide walks through the Policy Studio in
the admin UI in the order an operator uses it, from a draft to a published
policy version, and for each step links the page that defines its
permissions, settings and limits instead of restating them. It covers both
state backends; what differs in cluster mode has [its own
section](#cluster-mode-differences). It does not describe the admin APIs
beyond naming them, and it sets no deprecation window (see the end of this
page). Each section ends with the tests that check its statements, and the
[last section](#not-covered-by-tests) lists the statements that rest on code
alone.

## Opening the Studio and its capabilities

The Studio is the admin UI page at `{ADMIN_PREFIX}/policy/studio`. It offers
each action from the permissions `GET /v1{ADMIN_PREFIX}/capabilities`
reports, and the gateway still decides every request. Without
`admin:policy:write` the Studio is read-only, and egress is always shown
read-only, because the policy API refuses an egress change. When the
gateway has no draft store, the Studio says that drafts are unavailable.
Where the deployment's configuration owns the policy, as with a
[configuration bundle](configuration-bundles.md), the Studio says so and
offers no draft or publication; validation, simulation, tests, replay and
analysis still work.

After 2.0.0-rc.3 the Studio opens in a simple view: **Edit** and
**Simulate**, with the overview, roles, routes, rules and tools. **Show all
tools** adds suggestions, tests, impact, optimize, evidence, identity
mappings, rate limits, egress, the JSON source and the revision
fingerprints, which the rest of this guide uses. The browser remembers the
choice. It never stores the draft.

Needs: [the Studio reference](reference/policy-studio.md#editing) and the
[policy administration permissions](reference/policy-api.md#reading-and-permissions).

**Verified by:** `admin-ui/src/views/PolicyStudioView.test.tsx#is read-only without admin:policy:write and shows egress without editing it`; `admin-ui/src/views/PolicyStudioView.test.tsx#offers no policy change when the deployment configuration owns the policy`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#offers runs only for the permissions the server reports`; `admin-ui/src/views/PolicyStudioSuggestions.test.tsx#gates every action on the permissions the gateway reports`; `admin-ui/src/views/PolicyStudioView.test.tsx#explains that drafts are unavailable when the gateway has no draft store`

## Drafts

A draft is a candidate policy kept on the server, owned by the principal
that saved it and pinned to the live policy revision it was edited from.
Saving or editing a draft changes no enforcement and emits no
`policy.changed`; a draft becomes the live policy only when it is published.
Every other principal gets the same answer as for a draft that does not
exist, and a draft expires some time after its last write. The Studio sends
the text on screen to validation as it is edited, shows only the answer for
the text still on screen, and saves that text under the draft's ETag; a
draft changed elsewhere offers an explicit choice instead of overwriting it.
Drafts and unsaved edits are held in page memory, never in browser storage,
and leaving the page with unsaved edits asks first.

Needs: [policy drafts](reference/policy-drafts-api.md) (the routes, their permissions, the bounds and the expiry).

**Verified by:** `gateway/src/admin_policy_drafts_tests.rs#a_policy_draft_is_inactive_until_published_under_both_preconditions`; `gateway/src/admin_policy_drafts_tests.rs#policy_drafts_belong_to_their_owner_alone`; `gateway/src/admin_policy_drafts_tests.rs#an_expired_draft_is_gone_for_every_route`; `admin-ui/src/views/PolicyStudioView.test.tsx#edits a rule in a structured editor and validates the exact text as it is typed`; `admin-ui/src/views/PolicyStudioView.test.tsx#keeps only the validation answer for the text still on screen`; `admin-ui/src/views/PolicyStudioView.test.tsx#saves under the draft ETag and offers explicit choices when the draft changed elsewhere`; `admin-ui/src/views/PolicyStudioView.test.tsx#asks before leaving with unsaved edits and keeps the draft out of browser storage`

## Moving to v1 and mapped roles

A 0.x candidate is converted to policy v1 through the gateway's convert
route, which changes no live policy; the Studio lists the changes the
gateway reports and keeps the converted document as a local edit until the
draft is saved. **Use identity mappings** starts a mapped-role policy in the
draft, whose mappings then go through the same diagnostics, save and
publication review as any other edit. What v1 and mapped-role mode change,
how a cluster admits them, and how to roll back is in the migration guide.

Needs: [Policy v1 and mapped-role migration](policy-migration.md)
([Converting](policy-migration.md#converting), [Moving to mapped
roles](policy-migration.md#moving-to-mapped-roles), [Rolling
back](policy-migration.md#rolling-back)).

**Verified by:** `gateway/src/admin_policy_app_tests.rs#policy_convert_returns_the_v1_document_without_changing_the_live_policy`; `admin-ui/src/views/PolicyStudioView.test.tsx#converts a 0.x draft through the gateway and lists what changed`; `admin-ui/src/views/PolicyStudioView.test.tsx#takes an issuer-bound role mapping through diagnostics, draft save and publication review`

## Validation and lockout findings

Every candidate is checked by `POST /v1{ADMIN_PREFIX}/policy/validate`,
which also runs the cross-resource checks against the rest of the
deployment. Two of the findings that block publication are lockout
findings: `policy_write_unreachable`, when the live policy lets some
principal change the policy through the API and the candidate lets none,
and `publisher_policy_write_lost`, when the caller can replace the live
policy but could not replace the candidate. Every policy write, a draft
publication included, runs the same checks and refuses a lockout with
`400`, writing nothing and auditing `policy.publication_refused`.

Needs: [checking a policy](reference/policy-api.md#checking-a-policy) (every finding code and the uses it blocks). What an operator
can do when admin access is lost anyway is in [Recovery and
lockout](deployment/recovery-and-lockout.md).

**Verified by:** `gateway/src/admin_policy_app_tests.rs#policy_validate_reports_lockout_for_the_caller_and_everyone`; `gateway/src/admin_policy_app_tests.rs#policy_put_refuses_an_administrator_lockout_without_writing_and_audits_it`; `gateway/src/admin_policy_drafts_tests.rs#publishing_a_draft_runs_the_cross_resource_checks_of_every_policy_write`

## Simulate

**Simulate** decides synthetic cases under one candidate: the open draft's
text as it is on screen, unsaved edits included, or the live policy. A draft
candidate is sent inline and never stored, and a run is pinned to the live
policy ETag the Studio read, so a live policy that changed since is refused
and nothing runs. Each answer keeps the policy decision, its enforcement and
the effect at that stage apart, so a shadowed deny is never shown as an
allow. A simulation changes no live policy; what it establishes and what it
does not is on the simulation page.

Needs: [Policy simulation](policy-simulation.md) ([What a simulation means,
and what it does
not](policy-simulation.md#what-a-simulation-means-and-what-it-does-not),
[Discovering simulation
limits](policy-simulation.md#discovering-simulation-limits), [Limits and
what comes later](policy-simulation.md#limits-and-what-comes-later)); the
permissions in [the workbench reference](reference/policy-studio.md#workbench).

**Verified by:** `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#simulates the unsaved draft against the live revision and shows each answer as a waterfall`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#reports a stale live revision and a refused case without a result`; `gateway/src/admin_policy_simulations_tests.rs#an_inline_candidate_is_validated_like_a_policy_write_and_never_stored`

## Test and the stored suite

**Test** runs the same cases, each with an expectation, against the live
policy under `If-Match` or against the draft text, and never shows an
undecided case as a pass. The cases can be stored beside the policy as the
stored suite, after a confirmation that names the version they replace; a
suite the live policy fails is still stored. With
`POLICY_TESTS_REQUIRED=true`, every publication through the policy admin API
also runs the stored suite and is refused when no suite is stored or a case
does not pass. The Studio shows such a refused publication with its counts
and offers running the stored suite against the draft.

Needs: [Policy test suites](policy-tests.md) ([Storing a suite beside the
policy](policy-tests.md#storing-a-suite-beside-the-policy), [Requiring the
stored suite before
activation](policy-tests.md#requiring-the-stored-suite-before-activation),
[Limits and what comes later](policy-tests.md#limits-and-what-comes-later));
[POLICY_TESTS_REQUIRED](configuration.md#policy_tests_required).

**Verified by:** `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#tests the live policy under If-Match and never reads an undecided case as a pass`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#Test asks before replacing a stored suite the cases on screen were not loaded from`; `gateway/src/admin_policy_test_gate_tests.rs#a_suite_the_active_policy_fails_is_stored_and_reported`; `gateway/src/admin_policy_test_gate_tests.rs#every_publication_path_is_refused_when_the_stored_suite_fails`; `gateway/src/admin_policy_test_gate_tests.rs#a_publication_with_no_stored_suite_is_refused`; `admin-ui/src/views/PolicyStudioView.test.tsx#a publication refused by the required stored suite names its status and counts and offers running the stored suite`

## Replay and Impact

**Impact** starts a bounded replay job that decides a window of the
recorded audit history under the candidate and compares the result with the
policy the job was pinned to. The view polls the job and shows `no_data` as
its own state, not as zero decisions. A start whose answer was lost is
checked under the same idempotency key, which never starts a second job. A
job is served only to the principal that started it, and finished results
are bounded per principal and expire.

Needs: [Replay jobs](policy-replay.md#replay-jobs)
([Bounds](policy-replay.md#bounds), [Impact
comparison](policy-replay.md#impact-comparison)); the permissions in
[the workbench reference](reference/policy-studio.md#workbench).

**Verified by:** `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#replays a window as a job, polls it, and shows no data as its own state`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#checks an unconfirmed replay start under the same key instead of starting another`; `gateway/src/admin_policy_replays_tests.rs#a_replay_job_runs_to_an_aggregate_deterministic_result_and_audits_its_lifecycle`; `gateway/src/admin_policy_replays_tests.rs#a_job_is_served_only_to_the_principal_that_started_it`; `gateway/src/admin_policy_replays_tests.rs#finished_results_are_bounded_per_principal_and_expire`

## Optimize, analysis and suppressions

**Optimize** lists the validator's findings about the candidate and moves
to the field a finding names. **Run analysis** asks the conservative
structural analyzer about the same candidate, which reports findings and
applies nothing. A policy writer can suppress a finding of the live policy
and expire the suppression; a draft's findings are never suppressed. An
analyzer patch is applied to the open draft only as an unsaved edit, or
starts a new draft pinned to the live revision and changes nothing live,
and a patch with an expanding or unknown effect asks for confirmation
first.

Needs: [Policy analysis](policy-analysis.md) ([Advisory
patches](policy-analysis.md#advisory-patches), [Bounds and
completeness](policy-analysis.md#bounds-and-completeness),
[Suppressions](policy-analysis.md#suppressions)).

**Verified by:** `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#lists the validator findings for review and opens one in the draft editor`; `gateway/src/admin_policy_analyses_tests.rs#analyzing_the_active_policy_reports_findings_applies_nothing_and_audits_counts_only`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#analyzes the live policy, suppresses a finding and expires the suppression`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#offers suppressions only to policy writers`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#analyzes the open draft as its text and offers no suppression of it`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#Optimize applies an analyzer patch to the open draft as an unsaved edit and marks the analysis stale`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#Optimize starts a draft from the live policy with the patch, pinned to the live ETag, and changes nothing live`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#Optimize confirms before applying an expanding or unknown-effect patch`

## Suggestions

**Suggestions** lists the discovery rule suggestions with their evidence,
freshness, routing classification and the position their rule would take.
Reviewing one opens its rule in a draft pinned to the live policy, which is
inactive until published; a superseded suggestion offers only dismiss. A
suggestion is accepted only by publishing its draft with the suggestion's
binding, after a confirmation, and the draft can also be published without
accepting it.

Needs: [suggestions in the Studio](reference/policy-studio.md#suggestions) and
[publishing a draft](reference/policy-drafts-api.md#publishing).

**Verified by:** `admin-ui/src/views/PolicyStudioSuggestions.test.tsx#lists each suggestion with its evidence, freshness, routing and position, and labels superseded ones in text`; `admin-ui/src/views/PolicyStudioSuggestions.test.tsx#a superseded suggestion offers only dismiss`; `gateway/src/admin_suggestion_drafts_tests.rs#a_suggestion_opens_as_an_inactive_draft_pinned_to_the_live_policy`; `admin-ui/src/views/PolicyStudioSuggestions.test.tsx#accepts the suggestion only by publishing its draft with the binding, after confirmation`; `admin-ui/src/views/PolicyStudioSuggestions.test.tsx#publishes without accepting when the operator chooses so, and explains a stale binding`; `gateway/src/admin_suggestion_acceptance_tests.rs#a_publication_bound_to_its_suggestion_accepts_it_with_the_draft`

## Publishing a draft, history and rollback

Publishing is offered only for a saved draft whose base is the live policy
and whose validation blocks nothing. It asks for a confirmation and
publishes exactly what that confirmation showed; a change to the draft
withdraws it. The confirmation says in words what the publication changes:
each rule, route, role, mapping, tool, limit and setting that is added,
removed, changed or moved, with what it does now and what it will do. A
rollback in **History** and a request in **Approvals** show the same
comparison before anything is confirmed. A draft whose base is no longer live is refused until its
owner rebases it, which re-pins it without merging. The draft also shows
whether the tools, Connections, configuration or egress controls it was
saved against have changed since; a publication they changed under is
refused, and the Studio validates the draft again for review. A draft that
opens access widely (a default of allow, shadow enforcement or a `*` grant)
names each such risk in the confirmation, and confirming acknowledges exactly
those, for 15 minutes; if they change first, the publication is refused and
the Studio asks for another review. A save whose answer is
lost is not sent again; the Studio reads the draft to learn what happened.
Every publication appends one policy history version, and the **History**
view rolls back to a version as a new version, for a principal with
`admin:policy:write` only.

With [`POLICY_APPROVAL_REQUIRED`](configuration.md#policy_approval_required)
on, no change is published on one person's word. The first try, wherever it
is made in the admin UI, sends the change to **Policy > Approvals** and
leaves the live policy as it is. Another signed-in person who holds
`admin:policy:approve` reads the comparison there and approves or rejects it,
and an approved change is then published from the same page.

Needs: [the publication checks](reference/policy-drafts-api.md#publishing), and
[history and rollback](reference/policy-api.md#history-and-rollback).

**Verified by:** `admin-ui/src/views/PolicyStudioView.test.tsx#publishes only a saved, valid draft, after confirmation, bound to the reviewed revisions`; `admin-ui/src/views/PolicyStudioView.test.tsx#withdraws a publish confirmation when the draft changes and publishes only what was reviewed`; `gateway/src/admin_policy_drafts_tests.rs#publishing_a_draft_whose_base_moved_is_refused_until_it_is_rebased`; `gateway/src/admin_policy_drafts_tests.rs#publishing_a_draft_whose_resources_changed_is_refused_until_it_is_reviewed_again`; `gateway/src/admin_policy_drafts_tests.rs#a_draft_with_risks_is_published_only_with_an_exact_recent_acknowledgement`; `admin-ui/src/views/PolicyStudioView.test.tsx#names the risks a publication carries and validates again when resources moved`; `admin-ui/src/views/PolicyStudioView.test.tsx#says whether the resources a draft was saved against changed, and validates again when that refuses a publication`; `admin-ui/src/views/PolicyStudioView.test.tsx#shows a stale base and rebases only when asked, without merging`; `admin-ui/src/views/PolicyStudioView.test.tsx#treats a lost save answer as unknown and reads the draft instead of retrying`; `gateway/src/admin_policy_app_tests.rs#policy_history_records_every_policy_mutation_path_once`; `gateway/src/admin_policy_app_tests.rs#policy_rollback_restores_snapshot_appends_history_and_requires_write_permission`; `admin-ui/src/views/PolicyHistoryView.test.tsx#rolls back with a fresh current policy ETag and refreshes the first history page`; `admin-ui/src/views/PolicyHistoryView.test.tsx#renders read-only principals without enabled rollback controls`; `admin-ui/src/lib/policyComparison.test.ts#names the added, the removed and only the one rule that moved`; `admin-ui/src/views/PolicyApprovalsView.test.tsx#shows what a request changes and approves it`; `gateway/src/admin_policy_approvals_tests.rs#every_publication_path_waits_for_a_second_person`

## Evidence packages

**Evidence** generates an evidence package about a policy history
version or a saved draft you own, with the sections you choose. Each
section needs the permissions of its own endpoint as well as the evidence
permission, and a stored run whose sections need a permission you lack
cannot be fetched. The package can be downloaded as the gateway's canonical
JSON, and a stored package is fetched again by its id as the same bytes.

Needs: [Policy evidence packages](policy-evidence.md)
([Permissions](policy-evidence.md#permissions), [Status
codes](policy-evidence.md#status-codes), [Limits and what comes
later](policy-evidence.md#limits-and-what-comes-later)).

**Verified by:** `gateway/src/admin_policy_evidence_tests.rs#evidence_needs_authentication_policy_read_evidence_read_and_each_sections_permission`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#requires evidence-read even when policy write is granted`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#downloads the gateway package for the saved draft and shows its limitations`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#a run whose sections need a missing permission cannot be fetched`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#fetches a stored package by id and offers the same bytes for download`

## Cluster mode differences

With `STATE_BACKEND=postgres` the database is the policy authority and no
writable `POLICY_FILE` is accepted. Drafts are kept in the database.
While a live member does not advertise that it can read policy v1, a write
that would commit a v1 document is refused (`409`,
`capability_not_advertised`) and nothing is written; the migration guide
lists the other operations gated so. Replay jobs are database rows, and a
replica that takes over a job after a lost lease counts every record exactly
once. How history, rollback, drafts and jobs behave there is on the cluster
pages linked below. All but the first test below need PostgreSQL and run in
`postgres-foundation-pg`, not `test`.

Needs: [Cluster mode](policy-migration.md#cluster-mode), [Cluster
jobs](policy-replay.md#cluster-jobs), [The policy control
plane](deployment/postgres.md#the-policy-control-plane).

**Verified by:** `gateway/src/config_tests.rs#postgres_mode_rejects_writable_local_authority_settings`; `gateway/src/storage/contract_tests.rs#postgres_policy_draft_store_satisfies_the_contract`; `gateway/src/admin_policy_app_tests.rs#cluster_policy_v1_documents_wait_for_every_live_member_to_read_them`; `gateway/src/admin_policy_replays_cluster_tests.rs#a_takeover_after_a_lost_lease_counts_every_record_exactly_once`

## Privacy, threats and verification

What the Studio keeps, shows and leaves out, and for how long, is in the
privacy document; what is enforced against each threat of ADR-0004 is in
the threat summary; and which tests check each required
verification is in the verification ledger. The Studio keeps cases,
results and stored-package lists in page memory, not in browser storage or
URLs.

Needs: [Policy Studio privacy](policy-studio-privacy.md), [Policy Studio
threat summary](policy-studio-threats.md), [verification
ledger](testing/issue-243-verification.md).

**Verified by:** `admin-ui/tests/policy-studio-live.spec.ts#keeps hypothetical callers, cases and results out of URLs and browser storage`; `admin-ui/src/views/PolicyStudioWorkbench.test.tsx#keeps stored packages out of browser storage`

**Not in this guide:** no end date or migration window is set for the 0.x
policy format or the per-rule preview
([What is not settled](policy-migration.md#what-is-not-settled)), so this
guide names none.

## Not covered by tests

These statements rest on code alone:

- The Studio's address, `{ADMIN_PREFIX}/policy/studio`, and the **History**
  view's, `{ADMIN_PREFIX}/policy/history` (`admin-ui/src/App.tsx`).
