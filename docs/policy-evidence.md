# Policy evidence packages

A policy evidence package is a reproducible, aggregate report about one
policy candidate: a **publication** (one version of the policy history) or a
**draft** (a server-side policy draft you own).
`POST /v1{ADMIN_PREFIX}/policy/evidence` assembles it on the server from what
the candidate's authority holds and what this gateway build recomputes from
it, and returns it as canonical JSON ([ADR-0004](adr/0004-policy-studio-authority-and-evidence.md)).

A package can cover:

- **Document digests**: the candidate's policy ETag and, for a policy v1
  document, its ADR-0004 semantic digest; the same for what it replaces (the
  history version before a publication, the live policy a draft is pinned
  to).
- **The approval as recorded** (publications only): when the history recorded
  the publication, by which operation, and what that operation was bound to.
- **Validation**: the candidate revalidated by this build with the checks
  `POST /policy/validate` applies, including the cross-resource checks and the
  resource snapshot they read.
- **Tests**: a [policy test suite](policy-tests.md) you send, or the stored
  suite pinned by its ETag, run against the candidate.
- **Simulation**: [synthetic cases](policy-simulation.md) you send, decided
  under the candidate and what it replaces.
- **Historical impact**: the result of a finished [replay job](policy-replay.md#replay-jobs)
  of yours whose candidate is the packaged document, with its comparison
  against the policy the job was pinned to and against what was recorded.
- **Analysis**: the conservative [structural analyzer](policy-analysis.md)'s
  findings over the candidate, with their proof basis, the suppressions that
  apply to them and whether the analysis was complete, as a separate
  manifest artifact.
- **A Markdown rendering** of the report, derived from it through a fixed
  template and bound by digest.

## What a package is, and what it is not

A package is evidence in the bounded sense ADR-0004 defines: a report over
pinned inputs, the limits applied and the limitations that remain. It is not
proof that the policy is safe, that its history or audit sources were
complete or untampered, or of compliance with any framework. Every package
says so in its own report. A publication's report carries:

> This package is unsigned. It reports what this gateway's policy history
> recorded about one publication and what this gateway build recomputed from
> it, under the stated versions and bounds. It does not prove that the policy
> is safe, that the history or audit sources it was read from were complete or
> untampered, or compliance with any framework.

A draft's report carries instead:

> This package is unsigned. It reports one server-side policy draft, as this
> gateway's draft workspace held it at the stated draft ETag, and what this
> gateway build recomputed from it, under the stated versions and bounds. It is
> not evidence of a publication: the draft may still change, expire or never be
> published. It does not prove that the policy is safe, that the sources it was
> read from were complete or untampered, or compliance with any framework.

The Markdown rendering repeats the statement of its report verbatim.

Every result in a package is computed by the server. A request names the
candidate and supplies inputs (a suite, cases, a replay job id, whether to
analyze); it cannot supply a digest, a result or a document. Generating a
package stores the package as a run owned by the caller for one hour, and
changes no policy or draft: it does not activate or change any policy, does
not touch or extend a draft, and leaves one `policy.evidence_exported` audit
event. The owner can fetch the same bytes again by the run's id within that
hour ([below](#fetching-a-stored-run)).

The package itself is always **unsigned**: its manifest binds every artifact by
digest, so it is integrity-checkable, but it says nothing about who produced
it. Where the gateway has a [signing key](#signed-attestations), it can also
sign a stored package, and the signature is a separate file. `ggctl evidence
verify` checks both offline ([below](#verifying-a-package)). It reports a
package without its attestation as `integrity_valid` and `unsigned`, never as
trusted.

## Requesting a package

In **Policy Studio → Evidence**, choose a version number from Policy history
or open a saved draft in the Edit tab. Save or rebase outstanding draft
changes before generating its package. Choose which evidence to include.
The Test and Simulate options use the cases on those tabs. Historical impact
uses the ID of a completed replay you own. Each option requires the
permissions listed below.

Choose **Generate evidence package** to read its trust statement, limitations,
report digest and Markdown report. **Download canonical JSON** saves the
original gateway response for offline verification. Changing the inputs or
leaving the Evidence tab discards the in-page download.

With `admin:policy:evidence:export`, **Sign package** asks the gateway for a
[signature](#signed-attestations) over the stored run and offers it as a
separate **Download signature** file, with the signing key's ID and what the
signature does not show. The page refuses an attestation about another package,
but it does not check the signature: use `ggctl evidence verify` with your own
trust bundle for that.

The result also names the stored run, "Stored on the gateway as `evr_...`
until" its expiry, or says that the package was not reported as stored.
Below it, **Stored packages** lists your unexpired runs newest first
([Listing your stored runs](#listing-your-stored-runs)), with how many of
your slots they use, each run's candidate, completeness, included sections,
size, creation and expiry times, report digest and policy ETag.
**Fetch package** downloads a run's exact bytes again through the same
**Download canonical JSON** link. It is disabled, with the reason, when a
section the run holds needs a permission you lack. The list loads when the
Evidence tab opens, after each new package, and after a fetch finds the run
gone. Nothing retries a request on its own: a list refused with `403` is not
requested again until you choose **Try again** or generate a package, and a
list that then loads clears the refusal.

To request the same format from the API:

```sh
curl --fail-with-body -sS -X POST "$GATEWAY/v1/admin/policy/evidence" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @evidence-request.json \
  -D headers.txt -o policy-evidence.json
grep -qi '^x-greengateway-policy-evidence-completeness: complete' headers.txt
grep -qi '^x-greengateway-policy-evidence-candidate-kind: publication' headers.txt
```

### The request

The body is a `policy-evidence-request.v1` document, published as
[`docs/schemas/policy-evidence-request.v1.schema.json`](schemas/policy-evidence-request.v1.schema.json):

```json
{
  "schema_version": "policy-evidence-request.v1",
  "publication": { "version": 12, "etag": "\"sha256:...\"" },
  "suite": { "schema_version": "policy-tests.v1", "cases": [] },
  "simulation": {
    "trace": "terminal",
    "projections": ["as_authored"],
    "cases": []
  },
  "replay_job_id": "rpl_...",
  "analysis": true
}
```

- `schema_version` must be exactly `policy-evidence-request.v1`.
- Exactly one candidate (`422 policy_evidence_invalid` with `missing_field` or
  `conflicting_field` otherwise):
  - `publication.version` is the policy history version, as
    `GET /v1{ADMIN_PREFIX}/policy/history` lists it: an integer from 1 to
    2^53 - 1. `publication.etag` (optional) pins the document you reviewed: a
    stored document with a different policy ETag is `409`.
  - `draft` names one of your [server-side drafts](configuration.md) by
    `draft_id` and the strong `draft_etag` you reviewed it at, both required,
    exactly as a simulation's `draft` candidate names one:
    `{"draft_id": "pd_...", "draft_etag": "\"sha256:...\""}`.
- `suite` (optional) is a complete `policy-tests.v1` suite, parsed exactly as
  `POST /policy/tests/runs` parses one, or a reference to the
  [stored suite](policy-tests.md#storing-a-suite-beside-the-policy):
  `{"source": "stored", "etag": "\"sha256:...\""}`. The ETag is required, so a
  package binds the stored version its reader reviewed and never whichever is
  stored when it is assembled; the request digest covers it. A stored suite
  that no longer carries that ETag is `409` (`policy_evidence_suite_mismatch`)
  and no package is produced; no stored suite is `404`
  (`policy_tests_not_found`), and a store that cannot be read `503`
  (`policy_tests_unavailable`). Diagnostics are located under `/suite`.
- `simulation` (optional) holds `cases` (1 to 256 `policy-simulation.v1`
  cases), `projections` (`as_authored` and `enforce_all_shadow`; default
  `["as_authored"]`) and `trace` (`terminal`, the default, or `matched`). A
  `full` trace is not part of an evidence package.
- `replay_job_id` (optional) names a replay job you started that has finished
  with a result (`completed` or `completed_incomplete`).
- `analysis` (optional, boolean) set to `true` runs the structural analyzer
  over the candidate and adds its results to the package. Omitted or `false`
  leaves them out.

Unknown members, repeated member names (`400`), credential-shaped members
(`token`, `authorization`, `headers` and similar, refused as `forbidden_field`)
and `null` sections are refused with structured, value-free diagnostics
(`422 policy_evidence_invalid`). The request digest in the report is the
ADR-0004 semantic digest of the request (media type
`application/vnd.greengateway.policy-evidence-request+json`), so two requests
that differ only in whitespace or member order name the same inputs.

### Permissions

Every package needs both `admin:policy:read` and the new
`admin:policy:evidence:read`, checked before the body is read. A section adds
the permissions of its own endpoint, checked before any history, draft or
policy read and any evaluation, so nothing can be learned through a package
that could not be read directly:

| Section | Additional permissions |
| --- | --- |
| `suite` (inline or the stored suite) or `simulation` | `admin:policy:simulate` |
| `replay_job_id` | `admin:policy:simulate` and `admin:audit:read` |
| `analysis` | `admin:policy:analyze` |

A draft needs no permission beyond the two, because reading your own draft
needs only `admin:policy:read`, but it is served only to its owner: another
principal's draft is the same `404 policy_draft_not_found` as one that does
not exist. A replay job is likewise served only to the principal that started
it, as on the replay routes. The admin capabilities endpoint lists
`admin:policy:evidence:read` when it is held. The route-level RBAC rule for
`POST /v1/admin/policy/evidence` should grant `admin:policy:evidence:read`
ahead of the catch-all `admin:policy:write` rule for unsafe policy methods:
the request that stores a run stays under `admin:policy:evidence:read`, as
the owner ruled for #243 item 20; see `dev/policy.json`.

Fetching a stored run (`GET /v1/admin/policy/evidence/{id}`) needs the same
two permissions, and then the permissions of each section the stored package
holds, read from the run's stored section flags with the table above: a
package with tests, cases or a replay needs `admin:policy:simulate`, one with
a replay also `admin:audit:read`, and one with an analysis
`admin:policy:analyze`. A missing one is `403` naming it, before any byte is
served. Route-level RBAC covers the fetch under the `admin:policy:read` rule
for safe policy methods.

[Signing a stored run](#signed-attestations) needs everything fetching it
does and `admin:policy:evidence:export` as well. That permission implies none
of the others, and none of them implies it, so a role can read evidence
without being able to have the gateway sign it. The route-level rule for
`POST /v1/admin/policy/evidence` covers the attestation route by prefix; the
handler checks the rest.

## The package

The response body is the package's [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)
(JCS) bytes, served as `application/vnd.greengateway.policy-evidence+json`
with `Cache-Control: no-store` and a fixed download name:
`Content-Disposition: attachment; filename="policy-evidence.json"` for a
publication, `filename="policy-draft-evidence.json"` for a draft. Three
headers repeat what a pipeline usually gates on:
`X-GreenGateway-Policy-Evidence-Completeness` (`complete` or `incomplete`),
`X-GreenGateway-Policy-Evidence-Digest` (the report digest) and
`X-GreenGateway-Policy-Evidence-Candidate-Kind` (`publication` or `draft`). A
gate that admits a publication should check the candidate kind as well as the
completeness: a draft's package can be complete. Two more headers follow them
and name the stored run the package is:
`X-GreenGateway-Policy-Evidence-Run-Id` (`evr_` and 32 lowercase hexadecimal
characters) and `X-GreenGateway-Policy-Evidence-Run-Expires-At`, when the run
stops being served (RFC 3339 in UTC, on the gateway's store clock). Neither is
part of the package bytes, which carry no expiry. The package schema is
published as
[`docs/schemas/policy-evidence.v1.schema.json`](schemas/policy-evidence.v1.schema.json).

### Envelope and manifest

```json
{
  "schema_version": "policy-evidence.v1",
  "generated_at": "2026-10-28T12:00:00Z",
  "manifest": [
    {
      "name": "report",
      "media_type": "application/vnd.greengateway.policy-evidence-report+json",
      "schema_version": "policy-evidence-report.v1",
      "digest": "sha256:...",
      "size": 18234
    },
    {
      "name": "analysis",
      "media_type": "application/vnd.greengateway.policy-analysis-results+json",
      "schema_version": "policy-analysis-results.v1",
      "digest": "sha256:...",
      "size": 6120
    },
    {
      "name": "report_markdown",
      "media_type": "text/markdown; charset=utf-8; variant=GFM",
      "schema_version": "policy-evidence-report-markdown.v1",
      "digest": "sha256:...",
      "size": 4410
    }
  ],
  "report": { },
  "analysis": { },
  "report_markdown": "# Policy evidence report\n..."
}
```

Each manifest entry names the envelope member of the same name, in this
order; `analysis` and its entry are present exactly when the request asked
for the analysis. For the JSON artifacts (`report`, `analysis`) `digest` is
the ADR-0004 semantic digest of the member: SHA-256 over the frame
`"GGDIGEST" 0x00`, then `semantic`, the media type, the schema version and
the member's JCS bytes, each preceded by its length as an unsigned 64-bit
big-endian integer; `size` is the length of those JCS bytes. For
`report_markdown`, a string, `digest` is the ADR-0004 source digest of its
UTF-8 bytes (the same frame with `source` in place of `semantic`) and `size`
their length. The report repeats the analysis entry in `analysis.artifact`, so
the report digest binds the analysis too. Everything a reader relies on is in
the report and the artifacts it names; the envelope adds only `generated_at`,
which no digest covers.

The package is deterministic: the same candidate, suite, cases, replay job
and, with the analysis, suppression records, judged by the same gateway build
under the same deployment checks, produce a byte-identical report, analysis
and Markdown, and so identical digests, on any platform and however many
packages are assembled at once. A test pins the digests of a package assembled
from fixed inputs, and it runs on Linux and on Windows. Two exports of the same
inputs differ only in `generated_at`. (Whether a suppression has ended is the
store's judgement when the package is assembled, so the same records can read
differently once one expires.)

### The report

| Member | What it holds |
| --- | --- |
| `schema_version`, `redaction_profile` | `policy-evidence-report.v1` and `policy-evidence-aggregate.v1` |
| `candidate_kind` | `publication` or `draft` |
| `gateway_version`, `evaluator` | The build and the evaluator semantics and context versions that judged the inputs |
| `request_digest` | The request's semantic digest |
| `publication` | Publications only: `version`; `policy` (`schema_version`, `etag`, `semantic_digest` or `null`); `predecessor` (the history version immediately before it, with the same identity, or `null`); and `predecessor_check` |
| `approval` | Publications only: the approval as recorded (below) |
| `draft` | Drafts only: `draft_id`, `revision`, the `draft_etag` you pinned, `policy` (the draft's document identity) and `base` (`source` `active` and the `policy` identity of the live policy the draft is pinned to) |
| `validation` | `basis` (`revalidated_by_this_build`), `valid`, up to 100 `diagnostics` in the form `POST /policy/validate` reports them, `diagnostics_truncated`, and the `resource_snapshot` the cross-resource checks read |
| `tests` | `{"included": false}`, or `included` and `results`: the `policy-test-results.v1` report, whose `policy.source` is `publication` or `draft`, and whose `suite.stored` names the stored version (`version` and `etag`) when the request named the stored suite |
| `simulation` | `{"included": false}`, or `included`, `mode` (`synthetic`), `trace`, `projections`, `base` (a publication's predecessor `version` and `etag`, a draft's base `etag`, or `null`), `candidate` (a publication's `version` and `etag`, a draft's `draft_revision` and `etag`), `not_evaluated`, `summary` and per-case `cases` as a simulation reports them |
| `replay` | `{"included": false}`, or `included`, `mode` (`historical_replay`), `state`, the job's `request_digest`, `evaluator`, `base` and `candidate` ETags, `projections`, `window`, `cutoff`, `limits`, `not_replayed`, `predecessor_check`, `result_digest` and the `policy-replay-results.v1` `result` |
| `analysis` | `{"included": false}`, or `included`, `artifact` (the manifest entry of the analysis), `analyzer` (its versions), `analyzed` (the source, ETag and stored identity it analyzed), `complete`, `limitations` (the analyzer's own), `suppressions` (`available`, `records`), `summary` (counts by severity, proof basis, code and suppression state) and `findings` (below) |
| `completeness`, `limitations` | `complete` exactly when `limitations` is empty |
| `trust` | `signed` (`false`) and the fixed `statement` quoted above for the candidate kind |

A package's `tests.results` and `simulation` carry no `resource_snapshot` or
`resource_freshness`, unlike the answers of the test-run and simulation
endpoints: the package's `validation.resource_snapshot` names the snapshot.

**Document digests.** The history and the drafts store keep the normalized
document, not the bytes it was submitted as, so a package carries no source
digest.
[ADR-0004](adr/0004-policy-studio-authority-and-evidence.md#exact-versions-stable-identity-and-resource-snapshots)
records this as the exception to its rule of keeping both digests. A policy v1
document's semantic digest is the one `POST /policy/validate` reports for the
same document. A 0.x document has no normative normalization, so it has no
semantic digest; it is bound by its policy ETag alone, which is a
compatibility mechanism, and the report says so with
`policy_semantic_digest_unavailable`.

**The predecessor.** `predecessor` is the history version immediately before
the publication: what it replaced, as far as the history knows. When the
publication recorded the base it was made against (a draft's pinned base, or
the policy a bound shadow review was read under), `predecessor_check` compares
the two: `matches_recorded_base` or `differs_from_recorded_base`. Otherwise it
is `no_recorded_base`, or `no_predecessor` when no earlier version is in the
history. In standalone mode a history append can fail after its policy
change committed (the change then answers with
`X-GreenGateway-Policy-History-Warning`), so only a recorded base can reveal a
gap; in cluster mode the history is written in the commit's own transaction.
The policy file's own document is never a history version, so the first
version recorded after the history was configured has no predecessor. Nor
is an edit of `POLICY_FILE` or a restart: in standalone mode an operator can
change the live policy between two publications without writing a version,
so the history version before a publication is not necessarily the document
it replaced, and only a recorded base that matches shows that it was.
A draft's predecessor is always known: it is its `base`, the live policy, and
the simulation, the replay check and the cross-resource checks compare the
draft with it.

**The approval as recorded.** `approval.basis` is always `authorized_commit`:
the package reports the commit that made the version live. The
section reports `recorded_at`, `operation` (`policy_replaced`,
`policy_rolled_back`, `policy_draft_published`, `rule_created`,
`rule_updated`, `rule_deleted`, `rules_reordered`, `imported_from_standalone`,
`policy_approval_published` after 2.0.0-rc.3,
or `unrecognized` and `not_recorded`), and what the operation was bound to:
`draft` (the draft revision published and the base ETag it was pinned to),
`shadow_review` (the transition, the reviewed policy ETag and the evidence
digest of the review a promotion or disable was bound to),
`rollback_target_version`, and `rule_id`. With a [second
approver](configuration.md#policy_approval_required), the operation is
`policy_approval_published` and `second_approval` holds the requested operation,
when it was approved, and whether another person approved it. Only the members the gateway writes
are read, each only in the shape it writes it in; anything else is left out,
never repeated. `actor` is always `withheld`: an actor's subject is often an
email address. An authorized reader finds it under the same version in the
policy history. A draft has no approval: nothing has been committed.

**Validation.** Revalidation is a judgement by this build and this deployment's
checks at generation time; the history does not record what validation said at
publication time, and the drafts store judged a draft when it was saved. It
runs the document's own checks, the deployment checks (proxy dispatch, the
document format this deployment commits) and the cross-resource checks a
publication runs, reading the resources current now: references another
resource contradicts, and risks. Those checks judge a publication on its own,
as the replacement of itself: the checks that compare a publication with what
it replaced -- `egress_change_requires_restart` and `policy_write_unreachable`
-- are not repeated, because the history cannot show what it replaced (see
the predecessor above) and its commit ran them against the policy that was
live then. A draft is judged as the replacement of its base, the live policy
publishing it would replace, so those checks do run for it, including whether
it leaves `admin:policy:write` reachable. Neither runs the publisher-specific
lockout check, because the caller asking for evidence is not necessarily the
one who publishes and a package must not depend on who asks for it.
`resource_snapshot` is the snapshot those checks read, with the digest
`POST /policy/validate` reports for the same resources; a snapshot that could
not read every resource adds a `resource_unavailable` warning, which blocks
complete evidence. A suite, cases or an analysis cannot be evaluated against a
candidate that now fails a check they depend on: the request is refused with
`422 policy_evidence_publication_not_evaluable` (or
`policy_evidence_draft_not_evaluable`) and its diagnostics. Without any of
them, the package is still produced and reports `valid: false`.

**Simulation.** The cases are decided under the candidate and, as the base,
under what it replaces. A predecessor that no longer compiles under this build
leaves the candidate judged alone (`base: null`,
`simulation_base_not_evaluable`). A package supplies no egress controls and no
global rate lanes, in tests and cases alike, because this process's
configuration does not describe the gateway that served a publication or will
serve a draft: an egress case, or a rate sequence on a global lane, is
`incomplete` (`missing_egress_controls`, `missing_rate_lane_configuration`),
and a sequence on an override runs on the candidate's own limits.

**Historical impact.** A replay job's result describes the candidate it
replayed, so a job is bound only when its candidate's policy ETag is the
packaged document's (`409 policy_evidence_replay_binding_stale` otherwise), and
only while the policy resources it was admitted under are unchanged (`409
policy_evidence_replay_resources_stale` otherwise; see
[the replay's `resource_freshness`](policy-replay.md#the-result)). Its
impact comparison is against the active policy the job was pinned to, so
`predecessor_check` says whether that base is what the candidate replaces
(`matches_predecessor`): a job started before publication, with the draft's
document as an inline or draft candidate, compares the publication with what
it replaced. A job started afterwards compares the published policy with
itself and with the record (`differs_from_predecessor`); it is still
reported, and the package names `replay_base_not_predecessor`. The section
repeats the job's own bindings, projections, window, cutoff and limits and its
counts-only result, including the [impact comparison](policy-replay.md#impact-comparison)
and the bounded statement it makes, exactly as the job produced them. It
leaves out the job id, and `result_digest` ties the section to the job's
`policy.replay_completed` audit record. The package adds no statement of its
own about newly allowed decisions.

### Draft packages

A draft package is about a server-side draft you own, read exactly as a
simulation reads a draft candidate and never written:

- It must be yours (`404 policy_draft_not_found` otherwise, exactly as for a
  draft that does not exist), unexpired (`410 policy_draft_expired`), still at
  the `draft_etag` you named (`412 policy_draft_stale`), and pinned to the
  live policy (`409 policy_draft_base_stale` once the live policy has moved:
  the draft is never rebased into a package). Without a drafts store the
  request is `503 policy_drafts_unavailable`.
- The report is labelled `candidate_kind: draft`, carries `draft` instead of
  `publication` and `approval`, names the draft's base as what it replaces,
  and carries the draft trust statement. The published schema refuses a draft
  report that carries a publication's members, and a publication report that
  carries a draft's.
- It is never presented as a publication: its download name, its candidate
  kind header, its Markdown heading and its trust statement all say draft. A
  complete draft package is complete evidence about the draft at that ETag,
  not about any publication; publishing the draft is a separate, ordinary
  publish under its own preconditions.

### The analysis

With `analysis: true` the package carries the conservative structural
analyzer's results over the candidate as the `analysis` artifact, and the
report summarizes them.

**The artifact** is the `policy-analysis-results.v1` document
`POST /v1{ADMIN_PREFIX}/policy/analyses` returns for the same candidate given
as a `revision` (a publication) or `draft` candidate, with three differences:
it has no `base` (no active policy was pinned, and the report names what the
candidate replaces), its `request_digest` is the evidence request's, and
`analyzed.source` is `revision` (with `version`) or `draft` (with `draft_id`
and `draft_revision`). Its findings, fingerprints, proof bases, lanes,
rationales, remediations and advisory patches are the analyzer's own; see
[policy analysis](policy-analysis.md), including what it cannot see. A
candidate patch is never applied.

**Suppressions** are read once per package and applied exactly as an analysis
applies them: a finding is `suppressed` only when a record names its
fingerprint and code, the candidate's ETag and semantic digest and the
complete resource snapshot validation read, and has not ended; otherwise a
record naming it is reported as `suppression_mismatched` or
`suppression_expired` and hides nothing. A suppressed finding is still listed
and counted. A suppression's reason never enters a package. When the records
cannot be read, nothing is suppressed, `suppressions.available` is `false`,
and the package is incomplete (`analysis_suppressions_unavailable`).

**The report's `analysis.findings`** lists, for every finding of the
artifact, its `code`, `fingerprint`, `severity`, `proof_basis` (`proven`,
`heuristic` or `inconclusive`), `element` (section, JSON Pointer, position,
stable id, role name) and `suppression` (`null`, or `state`,
`suppression_id` and, for a mismatched record, what it binds differently).
Rationales, remediations, lanes, details and patches stay in the artifact.

**Completeness.** An analysis that ran out of its comparison budget, its
two-second deadline or its findings cap is `complete: false` with the
analyzer's own limitation codes, says nothing about what it did not reach, and
makes the package incomplete (`analysis_incomplete`). A finding-free complete
analysis is not a statement that the policy is free of the problems the
analyzer looks for.

### The Markdown rendering

`report_markdown` is a GitHub-flavored Markdown rendering of the report for
human review. It is derived, and the JSON report is authoritative:

- It is rendered from the report's RFC 8785 bytes alone, through one fixed
  template (`policy-evidence-report-markdown.v1`): fixed headings, labels and
  sentences, with values from members the template names. Rendering the same
  report bytes always gives the same Markdown bytes, so a reader can render
  the report again and compare.
- It contains no more data than the report: every value it shows is a scalar
  of the report, written as an inline code span (or `none` for `null`), and a
  member the template does not name is never shown. It leaves much out:
  per-case results, the replay result and everything only the analysis
  artifact holds.
- Every value is sanitized: inside a code span, every character that is not
  printable ASCII, the backtick, the pipe, the backslash and a space at either
  end are written as `\u{XXXX}`, so no value can close its span, split a table
  cell, become a link or HTML, or carry a control, bidirectional or invisible
  character.
- It repeats the report's trust statement verbatim, and a report whose
  statement is not the fixed one for its candidate kind is not rendered at
  all.
- Its manifest entry binds it by the ADR-0004 source digest of its UTF-8
  bytes.

### Completeness and limitation codes

A report is `complete` only when every section is present and complete and
nothing below applies. An incomplete report never satisfies an
evidence-complete gate. `limitations` lists, sorted:

| Code | Meaning |
| --- | --- |
| `policy_semantic_digest_unavailable` | The candidate is a 0.x document, which has no normative normalization; it is bound by its ETag alone |
| `predecessor_not_in_history` | No earlier version is in the history, so what the publication replaced is unknown and a simulation has no base |
| `predecessor_differs_from_recorded_base` | The history version before the publication is not the base the publication recorded it was made against |
| `validation_blocks_evidence` | Revalidation reported a diagnostic whose `blocks.evidence` is `true`, such as a 0.x document's missing element ids |
| `validation_diagnostics_truncated` | Revalidation reported more than 100 diagnostics |
| `tests_not_included` | The request carried no suite |
| `tests_incomplete` | The suite's status is `incomplete` or `error`: a case was undecided or refused. A `failed` suite is complete evidence of the failure |
| `simulation_not_included` | The request carried no cases |
| `simulation_base_not_evaluable` | What the candidate replaces no longer compiles under this build, so the cases were decided under the candidate alone |
| `replay_not_included` | The request named no replay job |
| `replay_incomplete` | The job is `completed_incomplete`: its window was truncated, passed its deadline, changed under it, or held no replayable record |
| `replay_base_not_predecessor` | The job compared the candidate with a policy other than what it replaces, so its impact is not the candidate's own |
| `analysis_not_included` | The request did not ask for the analysis |
| `analysis_incomplete` | The analyzer ran out of its comparison budget, its deadline or its findings cap |
| `analysis_suppressions_unavailable` | The suppression records could not be read, so no finding's suppression state is known |

### Verifying a package

`ggctl evidence verify policy-evidence.json` checks a package offline, with the
gateway's own digest code: the file must be exactly its RFC 8785 bytes, its
envelope must hold only what its manifest lists, and each artifact must have
its defined media type and schema version and the stated size and digest. See
[docs/ggctl.md](ggctl.md#evidence-verify) for its exit codes and report.

A reader without `ggctl` can check the manifest without trusting the transport
that delivered the package:

```python
import hashlib, json, struct

def framed(kind, entry, payload):
    frame = b"GGDIGEST\x00"
    for part in (kind, entry["media_type"].encode(),
                 entry["schema_version"].encode(), payload):
        frame += struct.pack(">Q", len(part)) + part
    return "sha256:" + hashlib.sha256(frame).hexdigest()

package = json.load(open("policy-evidence.json", encoding="utf-8"))
for entry in package["manifest"]:
    member = package[entry["name"]]
    if isinstance(member, str):  # report_markdown: its UTF-8 bytes
        payload, kind = member.encode("utf-8"), b"source"
    else:
        # A sketch: Python's encoder agrees with RFC 8785 for ASCII member
        # names, integers and short decimal fractions, which is what a report
        # and an analysis hold. Use a full RFC 8785 implementation where it
        # matters.
        payload = json.dumps(member, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        kind = b"semantic"
    assert len(payload) == entry["size"]
    assert framed(kind, entry, payload) == entry["digest"]
analysis = [e for e in package["manifest"] if e["name"] == "analysis"]
if analysis:
    assert package["report"]["analysis"]["artifact"] == analysis[0]
```

Python sorts keys by code point, which equals RFC 8785's UTF-16 order for
ASCII member names, and spells some numbers (such as `1e-07`) differently from
RFC 8785, so treat a mismatch from this sketch as a reason to check with a
conforming encoder. A matching digest shows that an artifact is the one the
manifest names. Without a signature it does not show who produced it.

## Signed attestations

The gateway can sign a stored run with a key it holds in a secret provider. The
answer is a **detached attestation**: a separate file that travels beside the
package, whose bytes do not change.

```sh
curl --fail-with-body -sS -X POST \
  "$GATEWAY/v1/admin/policy/evidence/$RUN_ID/attestation" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -o policy-evidence.attestation.json

ggctl evidence verify policy-evidence.json \
  --attestation policy-evidence.attestation.json --trust evidence-trust.json
```

What a signature means, in the words every attestation carries:

> The signature proves that the evidence package was produced by the holder of the trusted signing key and was not changed afterward. It does not prove that the mutable SQLite/PostgreSQL audit source was complete or untampered before export.

It makes nothing in the package more complete or more true than it was
unsigned, and the statement at the top of this document still holds.

### What is signed

The attestation is a [DSSE](https://github.com/secure-systems-lab/dsse)
envelope (`application/vnd.dsse.envelope.v1+json`) in RFC 8785 form, with one
Ed25519 signature, around an [in-toto Statement
v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) of
predicate type `https://greengateway.dev/policy-evidence/v1`. Its subjects are
the package file, by SHA-256, and the candidate policy. Its predicate repeats
the package's size, digest, manifest and `generated_at`, the candidate's ETag
and semantic digest and the report's completeness, and adds the signer's public
key and key ID, `signed_at` (this gateway's clock, not a trusted timestamp) and
the limitation above. A verifier derives the whole statement from the package
again and requires the signed one to be equal to it.

The caller chooses which of their own stored runs to sign and nothing else. The
request names the JSON media type, as every unsafe request to the gateway must,
but takes no body: one that carries any is refused, so the route cannot be
made to sign bytes or a digest of the caller's. The key signs nothing but
these statements. Signing stores nothing and changes no run; signing the same
run again gives an equally valid attestation with a later `signed_at`.

The answer is released only once its `policy.evidence_attested` audit event is
accepted. If the key cannot be resolved, is not usable, or the event cannot be
recorded, the answer is a refusal, no part of a signature is released, and the
package stays available, unsigned.

### The signing key

Give the gateway an alias, never the key:

1. Generate an unencrypted PKCS#8 Ed25519 key where your secrets are managed:
   `openssl genpkey -algorithm ed25519 -out evidence-signing.pem`.
2. Store it in a secret provider: a file or variable named by
   [CONNECTION_SECRET_ALIASES](configuration.md#connection_secret_aliases), or
   Vault, a cloud secret manager or Kubernetes. The encrypted local store does
   not hold it.
3. Set [`POLICY_EVIDENCE_SIGNING_KEY_ALIAS`](configuration.md#policy_evidence_signing_key_alias)
   to its alias and restart. No Connection may bind that alias.
4. Export the public half for the trust bundle:
   `openssl pkey -in evidence-signing.pem -pubout -outform DER | base64`.

The gateway resolves the key for each signature and wipes it afterwards. Use a
key for this purpose alone; whoever holds it can sign evidence.

### The trust bundle

A verifier decides whom to trust from a file you give it, which must reach it
by another route than the package: from your configuration repository, say.
The attestation carries its own public key only so that a verifier can tell an
unknown signer from a broken signature. That key is never trusted for being
there.

```json
{
  "schema_version": "policy-evidence-trust.v1",
  "max_attestation_age_days": 400,
  "keys": [
    {
      "key_id": "sha256:...",
      "algorithm": "ed25519",
      "public_key": "...",
      "status": "active"
    }
  ]
}
```

The published schema is
[`policy-evidence-trust.v1`](schemas/policy-evidence-trust.v1.schema.json).
`public_key` is the DER public key (SubjectPublicKeyInfo) in base64, the one line
between the markers of a public key PEM. `key_id` is `sha256:` and the hex
SHA-256 of the same DER bytes:
`openssl pkey -in evidence-signing.pem -pubout -outform DER | sha256sum`.
A bundle holds 1 to 64 keys and is refused whole if any entry is inconsistent.
`max_attestation_age_days` is optional.

- **Rotate:** add the new key as `active` to every verifier's bundle, then
  replace the material behind the gateway's alias, then mark the old key
  `"status": "retired"` with `retired_at` (RFC 3339). What the old key signed up
  to then still verifies.
- **Revoke** a key that may have leaked with `"status": "revoked"`. Nothing it
  signed verifies any more, whatever date it carries, because whoever holds the
  key can write any date. Sign the packages you still need again; a run is
  kept for one hour, so keep the packages themselves if you must be able to
  regenerate evidence.

## Listing your stored runs

`GET /v1/admin/policy/evidence` lists the caller's own unexpired runs as JSON
metadata. It never carries a package:

```sh
curl --fail-with-body -sS "$GATEWAY/v1/admin/policy/evidence" \
  -H "Authorization: Bearer $TOKEN"
```

```json
{"runs":[{"run_id":"evr_0123456789abcdef0123456789abcdef","candidate_kind":"publication",
  "publication_version":7,"policy_etag":"\"sha256:...\"","report_digest":"sha256:...",
  "completeness":"complete",
  "sections":{"tests":false,"simulation":false,"analysis":false,"replay":false},
  "package_bytes":1234,"created_at":"2026-12-01T10:00:00Z","expires_at":"2026-12-01T11:00:00Z"}],
 "limits":{"ttl_seconds":3600,"max_evidence_runs_per_owner":8,"max_evidence_runs":32}}
```

- Each run has `run_id`, `candidate_kind`, then `publication_version` (a
  publication) or `draft_id` and `draft_revision` (a draft); the members of
  the other kind are absent, never `null`. Then `policy_etag`,
  `report_digest`, `completeness` (`complete` or `incomplete`), `sections`
  (whether the package holds `tests`, `simulation`, `analysis` and `replay`),
  `package_bytes`, and `created_at` and `expires_at` in RFC 3339 UTC. The
  names are those of the `policy.evidence_retrieved` event ([Audit](#audit)).
- `limits` states the caps: `ttl_seconds`, `max_evidence_runs_per_owner` and
  `max_evidence_runs`. How many runs other callers hold is not sent, as the
  deployment `429` does not say either.
- The list never sends the package, the request or package digest, the
  idempotency key, the package schema version or the owner.
- Runs come newest first by `created_at`, in the store's order. Runs created
  in the same second come in an order that depends on the backend (SQLite or
  PostgreSQL); the route does not re-sort them.
- Only runs whose issuer and subject are exactly the caller's and whose
  expiry is still ahead on the store's own clock are listed, so the sweeper's
  timing never matters. Because the caps count unexpired runs, the list holds
  at most `max_evidence_runs_per_owner` runs.
- It checks, in this order: authentication (`401`), then `admin:policy:read`
  and `admin:policy:evidence:read` (`403` naming the missing one). No run
  store configured, or a store that cannot be read:
  `503 policy_evidence_runs_unavailable`. A caller whose subject the store
  could never hold as an owner gets `200` with an empty `runs` and the same
  `limits`, without the store being read, as its fetch finds nothing (`404`)
  and its `POST` is `503`. A time that cannot be rendered is `500`.
- The permissions of each run's sections are not checked: the list carries
  only metadata the owner's own `POST` already received, never section
  content. Fetching the run checks them.
- Every answer from the handler (`200`, `403`, `500` and `503`) is
  `Cache-Control: no-store`; the `401`, and a refusal made before the route's
  handler runs, carry no cache header.
- Listing is not audited, as listing drafts or suppressions is not; each
  fetch is.
- No JSON schema is published for this response, as none is for the other
  list responses; this section documents it.

## Fetching a stored run

Every package the gateway serves is stored as a frozen run owned by the
caller: their canonical issuer and subject, as a draft's owner is. The run is
kept for one hour, and within that hour its owner can fetch the exact same
bytes again:

```sh
curl --fail-with-body -sS "$GATEWAY/v1/admin/policy/evidence/$RUN_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -D headers.txt -o policy-evidence.json
```

The answer is the stored package with the same eight headers the request that
stored it was answered with, the run id and expiry included. Every answer
after authentication (`200`, `403`, `404`, `410` and `503`), refusals
included, is `Cache-Control: no-store`; the `401`, and a refusal made before
the route's handler runs, carry no cache header. It checks, in this order:

1. Authentication (`401`), then `admin:policy:read` and
   `admin:policy:evidence:read` (`403` naming the missing one).
2. No run store configured: `503 policy_evidence_runs_unavailable`.
3. A malformed id, or a caller whose subject the store could never hold as
   an owner (one containing a NUL character), is `404` without the store
   being read.
4. A run the caller does not own is `404`, exactly as one that does not
   exist: the same status, headers and body,
   `{"error":"policy evidence run was not found","reason":"policy_evidence_run_not_found"}`,
   whether that run has expired or not. A store that cannot be read is
   `503 policy_evidence_runs_unavailable`.
5. The caller's own run past its expiry is `410 policy_evidence_run_expired`
   and is never served, whether or not it has been deleted yet; once it is
   deleted, it is `404`.
6. The permissions of each section the stored package holds
   ([Permissions](#permissions)), `403` naming the missing one.
7. A `policy.evidence_retrieved` audit event ([Audit](#audit)). The package
   is released only once the event is accepted; otherwise the answer is
   `503 policy_evidence_audit_unavailable`.

Nothing counts fetches: each successful fetch is one audit event. Nothing
frees a run early in this release; there is no delete route. A run whose
`POST` response was lost still holds its slot until it expires; its id is in
the owner's list and in the `policy.evidence_exported` event. A retried `POST` stores a new run:
the `Idempotency-Key` header is refused with `400 idempotency_key_unsupported`
as before, and no retry key is offered.

## Status codes

`POST /v1/admin/policy/evidence` answers:

| Status | Reason | When |
| --- | --- | --- |
| `200` | | The package |
| `400` | `policy_evidence_request_invalid` | The body is not JSON, or repeats a member name |
| `401` / `403` | | Not authenticated, or a permission above is missing |
| `404` | `policy_evidence_publication_not_found` | The history has no such version |
| `404` | `policy_draft_not_found` | You own no draft with that id |
| `404` | `policy_evidence_replay_job_not_found` | No replay job of yours has that id |
| `404` | | No policy history is configured (publications) |
| `408` | `policy_evidence_request_timeout` | The body did not arrive within five seconds |
| `409` | `policy_evidence_publication_mismatch` | `publication.etag` is not the stored document's ETag |
| `409` | `policy_draft_base_stale` | The live policy is no longer the one the draft is pinned to |
| `409` | `policy_evidence_replay_job_unfinished` | The job holds no result: pending, failed, cancelled, interrupted or expired (`state` names which) |
| `409` | `policy_evidence_replay_binding_stale` | The job's candidate is not the packaged document |
| `409` | `policy_evidence_replay_resources_stale` | A policy resource changed after the job was admitted; `resource_freshness` names which. Run the replay again |
| `410` | `policy_draft_expired` | The draft's TTL has passed |
| `412` | `policy_draft_stale` | The draft changed since the `draft_etag` you named |
| `413` | | The body exceeds `MAX_BODY_SIZE` or 2 MiB, whichever is lower |
| `422` | `policy_evidence_invalid` | The request is invalid; `diagnostics` say why |
| `422` | `policy_evidence_publication_not_evaluable` | The publication fails a check the requested suite, cases or analysis depend on, or no longer compiles |
| `422` | `policy_evidence_draft_not_evaluable` | The same, for a draft |
| `422` | `policy_evidence_case_refused` | The evaluator refused a simulated case |
| `422` | `policy_evidence_too_large` | The package, every artifact included, would exceed 4 MiB; it is refused whole, never cut short |
| `429` | `policy_evidence_busy` | Four packages are being assembled on this replica, or one of yours is |
| `429` | `policy_evidence_run_owner_quota_exceeded` | You already hold the per-owner maximum of stored runs (8); `max_evidence_runs_per_owner` names it. No package was released |
| `429` | `policy_evidence_run_deployment_quota_exceeded` | The deployment already holds its maximum of stored runs (32); `max_evidence_runs` names it. No package was released |
| `503` | `policy_evidence_history_unavailable` | The history could not be read |
| `503` | `policy_drafts_unavailable` | No drafts store is configured, or it could not be read |
| `503` | `policy_evidence_deadline_exceeded` | The suite and cases were not decided within five seconds |
| `503` | `policy_evidence_audit_unavailable` | The export could not be recorded; no package was released |
| `503` | `policy_replay_store_unavailable` | Cluster mode: the replay job store could not be read |
| `503` | `policy_evidence_runs_unavailable` | No run store is configured, no run id could be generated, your identity cannot be stored, or the run could not be stored; no package was released |

`GET /v1/admin/policy/evidence/{id}` answers:

| Status | Reason | When |
| --- | --- | --- |
| `200` | | The stored package |
| `401` / `403` | | Not authenticated, or a permission the fetch or a stored section needs is missing |
| `404` | `policy_evidence_run_not_found` | The id is malformed, or you own no run with that id |
| `410` | `policy_evidence_run_expired` | Your run has expired and is not yet deleted |
| `503` | `policy_evidence_runs_unavailable` | No run store is configured, or it could not be read |
| `503` | `policy_evidence_audit_unavailable` | The retrieval could not be recorded; no package was released |

`POST /v1/admin/policy/evidence/{id}/attestation` answers as the fetch does up
to its section permissions, then:

| Status | Reason | When |
| --- | --- | --- |
| `200` | | The attestation |
| `400` | `policy_evidence_attestation_body_refused` | The request carries a body |
| `403` | | `admin:policy:evidence:export` is missing |
| `409` | `policy_evidence_signing_not_configured` | `POLICY_EVIDENCE_SIGNING_KEY_ALIAS` is unset |
| `429` | `policy_evidence_busy` | Four signatures are being made on this replica |
| `500` | | The stored run could not be attested |
| `503` | `policy_evidence_signer_unavailable` | The key did not resolve within 15 seconds, or is not one usable key; nothing was signed |
| `503` | `policy_evidence_audit_unavailable` | The signature could not be recorded; it was not released |

`GET /v1/admin/policy/evidence` answers:

| Status | Reason | When |
| --- | --- | --- |
| `200` | | Your unexpired runs and the caps; an empty list for an identity the store cannot hold |
| `401` | | Not authenticated |
| `403` | | `admin:policy:read` or `admin:policy:evidence:read` is missing; the answer names which |
| `500` | | A run's time could not be rendered |
| `503` | `policy_evidence_runs_unavailable` | No run store is configured, or it could not be read |

## Privacy

A report follows the `policy-evidence-aggregate.v1` redaction profile: digests,
ETags, versions, stable codes, counts, timestamps of history records and of the
replay window, and case, rule, route, draft, finding and suppression
identifiers. It carries no policy content, no fixture value (paths, subjects,
roles of hypothetical callers), no audit record or replay sample, no actor
identity, no request id, source address or user agent, no suppression reason,
and no free-text error detail. Validation diagnostics are the stable code,
JSON Pointer, element id and fixed message and remediation
`POST /policy/validate` returns, never its free-text detail. The test,
simulation and analysis sections are the same value-free results their own
endpoints return: an analysis names elements by section, JSON Pointer,
position, stable id and, for a role, its name, as `POST /policy/analyses`
does, and its texts are the analyzer's fixed rationales and remediations. The
Markdown rendering carries no more than the report. The evidence routes write
no file other than their stores, and tests keep planted secrets and personal
values out of the logs and the metrics.

A package is not self-contained: it does not embed the suite, the cases, the
policy documents or the replayed records, so it cannot be replayed without the
authorities it was read from, and it carries nothing those authorities would
not show an authorized reader.

## Audit

A package is released only once its `policy.evidence_exported` audit event is
accepted by the audit authority and its run is stored; under
`AUDIT_DURABILITY=required` an event that cannot be recorded withholds the
package (`503 policy_evidence_audit_unavailable`) and stores no run. The event
carries the acting principal and the request envelope, `run_id`,
`candidate_kind`, `publication_version` (a publication)
or `draft_id` and `draft_revision` (a draft), `policy_etag`,
`policy_semantic_digest`, `request_digest`, `report_digest`,
`analysis_digest`, `markdown_digest`, `completeness`, `limitations`, whether
tests, cases and the analysis were included, the suite status, the replay
`result_digest` and the package size. It never carries a case, a fixture
value, a finding, a suppression reason, policy content or the package itself.
Requests refused before the event are not recorded. A request whose run could
not be stored after its event was accepted (`429` at a cap, or `503
policy_evidence_runs_unavailable`) leaves a `policy.evidence_exported` event
whose `run_id` names no run, and no package was released for it.

`policy.evidence_retrieved` is the record that a stored run was read again.
It carries the acting principal and the request envelope, `run_id`,
`candidate_kind`, `publication_version` or `draft_id` and `draft_revision`,
`policy_etag`, `request_digest`, `report_digest`, `package_digest`,
`completeness`, whether tests, cases, the analysis and a replay were
included, `package_bytes`, and the run's `created_at` and `expires_at` (RFC
3339). It never carries the package. Refused fetches are not recorded.

`policy.evidence_attested` is the record that a stored run was signed: the
acting principal and the request envelope, `run_id`, `candidate_kind`,
`policy_etag`, `report_digest`, `package_digest`, `completeness` and the
`public_key_id` it was signed with. It never carries the key's alias, the
signature or the package. Refused requests are not recorded;
`greengateway_policy_evidence_attestations_total` counts those that reached
the signer by `outcome` (`signed`, `not_configured`, `busy`,
`key_unavailable`, `failed`, `audit_unavailable`).

Listing your stored runs (`GET /v1/admin/policy/evidence`) is not audited.

## Limits and what comes later

Generation is synchronous: a body within `MAX_BODY_SIZE` or 2 MiB, whichever
is lower, that arrives within five seconds; at most 512 test cases and 256
simulation cases; a five-second deadline on deciding both, compilation
included, and then the analyzer's own two-second deadline, the one
`POST /policy/analyses` applies; a 4 MiB package, every artifact included; and
at most four packages being assembled at once per replica and one per caller,
each on a blocking thread. Work is admitted only once the body is in hand, and
its slot is held until the blocking work ends, even when the client
disconnects first. A package reads a publication from whichever authority
holds the history: the SQLite history beside the policy file in standalone
mode, the immutable PostgreSQL policy documents in cluster mode; a draft from
the drafts store of the same mode, and the suppressions from the same place
an analysis reads them. The two-replica release gate creates a draft on one
gateway, updates it on the other, and restarts the first. Both gateways must
return the same report and artifact manifest for the saved draft. The gate
also checks that another owner and a stale draft ETag cannot export it, and
that the live policy ETag is unchanged. An owner can bind a completed replay
job in standalone or PostgreSQL mode. The cluster gate starts a replay on one
replica and exports it from the other. An empty retained window must keep its
incomplete status and its result digest in the evidence package.

A stored run is kept for one hour. The store holds at most 8 unexpired runs
per owner and 32 per deployment, and a new run at a cap is refused, never
evicted: the request is answered `429` and no package is released. This
changes the endpoint for existing callers, which was unlimited: each
successful request now holds one of your 8 slots and one of the deployment's
32 for an hour, including one whose response was lost or aborted by the
client, and over a cap you get `429` until a run expires. A run that cannot
be stored withholds its package (`503`). The caps are checked before any
evaluation and again, under the store's lock, when the run is inserted after
its audit event.

The per-deployment cap is shared by every caller.
`429 policy_evidence_run_deployment_quota_exceeded` tells a caller only that
the deployment holds its maximum of unexpired runs, never whose runs they are
or which. A few principals at their own caps (four, at the default caps) can
hold every other caller at that `429` until their runs expire: nothing frees
a slot early in this release. This release has no delete route; a run frees
its slot when it expires.

Expired runs are never served, and a sweeper on every gateway deletes up to
64 of them a minute (each insert also deletes expired rows); readiness never
depends on it. Runs live in the policy history database's
`policy_evidence_runs` table in standalone mode and in migration 38's table in
cluster mode, so a run stored on one replica is fetched on any other. Each
run's row also records the raw digest and completeness of its package's
`validation.resource_snapshot`, including when the snapshot is incomplete, so
a reader must check completeness before relying on the digest. Both are
empty when the package has none, and for a run stored by an earlier build
even when its package carries one (runs expire after one hour). They are
not served and refuse nothing; a refusal of stale evidence is not part of
this release. The
two-replica release gate stores a run on one replica, fetches the same
package, digest and expiry on the other as its owner, and checks that another
owner gets the same `404` as for an id nobody holds. In standalone mode the
history database can grow by up to about 128 MiB at the caps (32 runs of up to
4 MiB) and does not shrink without `VACUUM`; an older build run against the
same database leaves expired rows in place.

Not part of this work, and not to be inferred from it:

- Timestamps or signing times from anyone but this gateway, transparency logs
  and certificate-based signer identities.
- Packages about an inline candidate.
