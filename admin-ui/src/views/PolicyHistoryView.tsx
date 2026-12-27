import { hasAdminPermission, useAdminCapabilities } from '../lib/adminCapabilities';
import { PolicyFileEdits } from './PolicyFileEdits';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';

import { AdminApiError } from '../lib/api';
import { saveFile } from '../lib/auditExport';
import { toCsv, withExportTime } from '../lib/csv';
import { utcTime } from './EventTime';
import { fetchPolicy, policyRuleNames, type PolicyDocument } from '../lib/policy';
import { POLICY_APPROVAL_REQUIRED_REASON } from '../lib/policyApprovals';
import {
  fetchPolicyBaseline,
  fetchPolicyHistory,
  fetchPolicyVersion,
  restorePolicy,
  rollbackPolicy,
  type PolicyBaseline,
  type PolicyDiffSummary,
  type PolicyVersion,
} from '../lib/policyHistory';
import { PolicyComparison } from './PolicyComparison';
import { RuleWorkspaceNav } from './RuleWorkspaceNav';

type HistoryViewError = {
  kind:
    | 'unauthorized'
    | 'forbidden'
    | 'history-unavailable'
    | 'policy-changed'
    | 'approval-required'
    | 'not-found'
    | 'bad-request'
    | 'network'
    | 'generic';
  message: string;
};

// What a rollback would replace and restore, read when it was asked for.
// Confirming rolls back over exactly this live policy, or not at all.
// Version 0 stands for the starting policy, which is not a version.
const STARTING_POLICY = 0;

type RollbackReview = Readonly<{
  version: number;
  live: PolicyDocument;
  liveEtag: string;
  target: PolicyDocument;
}>;

const HISTORY_PAGE_SIZE = 20;
const POLICY_CHANGED_MESSAGE =
  'Policy changed since this page loaded — refresh and retry.';

/** Asks who is signed in only here, so the page's own loading stays as it was. */
function PolicyFileEditsForReader() {
  const capabilities = useAdminCapabilities();
  return <PolicyFileEdits canReadAudit={hasAdminPermission(capabilities, 'admin:audit:read')} />;
}

export function PolicyHistoryView() {
  const [versions, setVersions] = useState<PolicyVersion[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  // Known once the page that ends the history has been loaded.
  const [baseline, setBaseline] = useState<PolicyBaseline | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const [loadError, setLoadError] = useState<HistoryViewError | null>(null);
  const [rollbackError, setRollbackError] = useState<HistoryViewError | null>(
    null,
  );
  const [rollbackNotice, setRollbackNotice] = useState<string | null>(null);
  const [rollbackWarning, setRollbackWarning] = useState<string | null>(null);
  const [canWritePolicy, setCanWritePolicy] = useState(false);
  // Names from the live policy: a version records a rule by its id alone.
  const [ruleNames, setRuleNames] = useState<RuleNames>(NO_RULE_NAMES);
  // The version being compared or rolled back to right now.
  const [rollingBackVersion, setRollingBackVersion] = useState<number | null>(
    null,
  );
  const [review, setReview] = useState<RollbackReview | null>(null);

  useEffect(() => {
    let isCurrent = true;

    async function loadInitialHistory() {
      setIsLoading(true);
      setLoadError(null);
      setRollbackError(null);
      setRollbackNotice(null);
      setRollbackWarning(null);
      setCanWritePolicy(false);

      try {
        const [policyResult, historyPage] = await Promise.all([
          fetchPolicy(),
          fetchPolicyHistory({ limit: HISTORY_PAGE_SIZE }),
        ]);
        if (!isCurrent) {
          return;
        }

        setCanWritePolicy(policyResult.canWrite);
        setRuleNames(policyRuleNames(policyResult.policy));
        setVersions(historyPage.versions);
        setNextCursor(historyPage.next_cursor);
        setBaseline(historyPage.baseline ?? null);
      } catch (error) {
        if (!isCurrent) {
          return;
        }

        setCanWritePolicy(false);
        setVersions([]);
        setNextCursor(null);
        setLoadError(toHistoryLoadError(error));
      } finally {
        if (isCurrent) {
          setIsLoading(false);
        }
      }
    }

    void loadInitialHistory();

    return () => {
      isCurrent = false;
    };
  }, []);

  const showWritePermissionNotice =
    !isLoading &&
    !loadError &&
    !canWritePolicy &&
    rollbackError?.kind !== 'forbidden';

  const resultCount = useMemo(() => {
    return `${versions.length} ${versions.length === 1 ? 'version' : 'versions'}`;
  }, [versions.length]);

  async function loadMoreHistory() {
    if (!nextCursor || isLoadingMore) {
      return;
    }

    setIsLoadingMore(true);
    setLoadError(null);

    try {
      const page = await fetchPolicyHistory({
        cursor: nextCursor,
        limit: HISTORY_PAGE_SIZE,
      });
      setVersions((current) => [...current, ...page.versions]);
      setNextCursor(page.next_cursor);
      setBaseline(page.baseline ?? null);
    } catch (error) {
      setLoadError(toHistoryLoadError(error));
    } finally {
      setIsLoadingMore(false);
    }
  }

  async function reviewRollback(version: number) {
    if (!canWritePolicy || rollingBackVersion !== null) {
      return;
    }

    setRollingBackVersion(version);
    setRollbackError(null);
    setRollbackNotice(null);
    setRollbackWarning(null);
    setReview(null);

    try {
      const [policyResult, target] = await Promise.all([
        fetchPolicy(),
        version === STARTING_POLICY ? fetchPolicyBaseline() : fetchPolicyVersion(version),
      ]);
      if (!policyResult.etag) {
        throw new Error('Current policy ETag was not returned; refresh and retry.');
      }
      if (target === null) {
        setRollbackError({
          kind: 'not-found',
          message:
            version === STARTING_POLICY
              ? 'The starting policy is no longer kept.'
              : `Version ${version} is no longer in the history.`,
        });
        return;
      }
      setReview({
        version,
        live: policyResult.policy,
        liveEtag: policyResult.etag,
        target,
      });
    } catch (error) {
      setRollbackError(toRollbackError(error));
    } finally {
      setRollingBackVersion(null);
    }
  }

  async function confirmRollback({ version, liveEtag, target }: RollbackReview) {
    if (!canWritePolicy || rollingBackVersion !== null) {
      return;
    }

    setRollingBackVersion(version);
    setRollbackError(null);

    try {
      const rollback =
        version === STARTING_POLICY
          ? await restorePolicy(target, liveEtag)
          : await rollbackPolicy(version, liveEtag);
      setCanWritePolicy(false);
      const refreshedPolicy = await fetchPolicy().catch(() => null);
      setCanWritePolicy(refreshedPolicy?.canWrite ?? false);
      if (refreshedPolicy) setRuleNames(policyRuleNames(refreshedPolicy.policy));
      setRollbackNotice(
        version === STARTING_POLICY ? 'Starting policy restored.' : 'Rollback applied.',
      );
      setRollbackWarning(
        rollback.historyAppendWarning
          ? 'Rollback applied, but it could not be recorded in version history.'
          : null,
      );
      await refreshFirstHistoryPage();
    } catch (error) {
      const historyError = toRollbackError(error);
      if (historyError.kind === 'forbidden') {
        setCanWritePolicy(false);
      }
      setRollbackError(historyError);
    } finally {
      setReview(null);
      setRollingBackVersion(null);
    }
  }

  async function refreshFirstHistoryPage() {
    const page = await fetchPolicyHistory({ limit: HISTORY_PAGE_SIZE });
    setVersions(page.versions);
    setNextCursor(page.next_cursor);
    setBaseline(page.baseline ?? null);
  }

  return (
    <main className="logs-page policy-history-page">
      <section
        className="panel logs-panel policy-history-panel"
        aria-labelledby="policy-history-heading"
      >
        <div className="section-heading logs-heading">
          <div>
            <h2 id="policy-history-heading">Policy version history</h2>
          </div>
          <span className="result-count">{resultCount}</span>
        </div>

        <RuleWorkspaceNav />

        {loadError ? <HistoryLoadErrorMessage error={loadError} /> : null}
        <PolicyFileEditsForReader />
        {showWritePermissionNotice ? <PolicyWritePermissionNotice /> : null}
        {rollbackError ? <RollbackErrorMessage error={rollbackError} /> : null}
        {rollbackNotice ? (
          <div className="error-panel alert success" role="status">
            <p>{rollbackNotice}</p>
          </div>
        ) : null}
        {rollbackWarning ? (
          <div className="error-panel alert warning" role="alert">
            <p>{rollbackWarning}</p>
          </div>
        ) : null}

        {isLoading ? (
          <div className="loading-state" role="status">
            Loading policy version history
          </div>
        ) : null}

        {!isLoading && versions.length === 0 && !loadError ? (
          <div className="empty-state">
            {baseline !== null
              ? 'Nobody has changed the policy through the gateway yet. The first change made here will appear as version 1.'
              : 'No policy versions have been recorded.'}
          </div>
        ) : null}

        {versions.length > 0 ? (
          <div className="form-actions">
            <button
              type="button"
              className="secondary-button"
              onClick={() =>
                saveFile(
                  `greengateway-policy-history-${new Date().toISOString().slice(0, 10)}.csv`,
                  policyHistoryCsv(versions, new Date()),
                  'text/csv;charset=utf-8',
                )
              }
            >
              Download as CSV
            </button>
            <span className="rule-hint">
              {nextCursor !== null
                ? 'The file holds the versions loaded on this page. Load more first for older ones.'
                : 'The file holds every version.'}
            </span>
          </div>
        ) : null}

        {versions.length > 0 ? (
          <ol className="policy-history-list" aria-label="Policy version history">
            {versions.map((version, index) => (
              <PolicyHistoryEntry
                canWritePolicy={canWritePolicy}
                isCurrentVersion={index === 0}
                isRollingBack={rollingBackVersion === version.version}
                isRollbackBusy={rollingBackVersion !== null}
                key={version.version}
                ruleNames={ruleNames}
                version={version}
                review={review?.version === version.version ? review : null}
                onReview={() => {
                  void reviewRollback(version.version);
                }}
                onConfirm={(reviewed) => {
                  void confirmRollback(reviewed);
                }}
                onCancel={() => setReview(null)}
              />
            ))}
          </ol>
        ) : null}

        {baseline !== null && nextCursor === null && !isLoading ? (
          <StartingPolicy
            baseline={baseline}
            canWritePolicy={canWritePolicy}
            isBusy={rollingBackVersion !== null}
            isComparing={rollingBackVersion === STARTING_POLICY}
            isLive={versions.length === 0}
            review={review?.version === STARTING_POLICY ? review : null}
            onReview={() => {
              void reviewRollback(STARTING_POLICY);
            }}
            onConfirm={(reviewed) => {
              void confirmRollback(reviewed);
            }}
            onCancel={() => setReview(null)}
          />
        ) : null}

        {nextCursor ? (
          <div className="policy-history-footer">
            <button
              type="button"
              className="secondary-button"
              disabled={isLoadingMore}
              onClick={() => {
                void loadMoreHistory();
              }}
            >
              {isLoadingMore ? 'Loading more' : 'Load more'}
            </button>
          </div>
        ) : null}
      </section>
    </main>
  );
}

function PolicyHistoryEntry({
  version,
  ruleNames,
  canWritePolicy,
  isCurrentVersion,
  isRollingBack,
  isRollbackBusy,
  review,
  onReview,
  onConfirm,
  onCancel,
}: {
  version: PolicyVersion;
  ruleNames: RuleNames;
  canWritePolicy: boolean;
  isCurrentVersion: boolean;
  isRollingBack: boolean;
  isRollbackBusy: boolean;
  review: RollbackReview | null;
  onReview: () => void;
  onConfirm: (review: RollbackReview) => void;
  onCancel: () => void;
}) {
  return (
    <li
      className="policy-history-entry"
      data-testid={`policy-history-entry-${version.version}`}
    >
      <div className="policy-history-marker" aria-hidden="true" />
      <div className="policy-history-content">
        <div className="policy-history-entry-heading">
          <div>
            <span className="badge neutral">Version {version.version}</span>
            <h3>{diffSummarySentence(version.diff_summary, ruleNames)}</h3>
            {namedRuleId(version.diff_summary, ruleNames) !== null ? (
              <span className="rule-hint">
                Rule ID <code>{namedRuleId(version.diff_summary, ruleNames)}</code>
              </span>
            ) : null}
          </div>
          <span className={`badge ${diffActionBadgeClass(version.diff_summary.action)}`}>
            {diffActionLabel(version.diff_summary.action)}
          </span>
        </div>

        <dl className="policy-history-meta">
          <div>
            <dt>Actor</dt>
            <dd>{version.actor}</dd>
          </div>
          <div>
            <dt>Created</dt>
            <dd>{utcTime(version.created_at)}</dd>
          </div>
          {version.diff_summary.action === 'policy_approval_published' &&
          version.diff_summary.requested_by ? (
            <div>
              <dt>Requested by</dt>
              <dd>{version.diff_summary.requested_by.subject}</dd>
            </div>
          ) : null}
          {version.diff_summary.action === 'policy_approval_published' &&
          version.diff_summary.approved_by ? (
            <div>
              <dt>Approved by</dt>
              <dd>
                <span>{version.diff_summary.approved_by.subject}</span>{' '}
                {version.diff_summary.approved_at ? (
                  <span className="rule-hint">
                    at {utcTime(version.diff_summary.approved_at)}. {version.actor} then
                    published it at {utcTime(version.created_at)}.
                  </span>
                ) : (
                  <span className="rule-hint">
                    before {version.actor} published it at {utcTime(version.created_at)}.
                  </span>
                )}
              </dd>
            </div>
          ) : null}
        </dl>

        <VersionChanges version={version.version} />

        {review !== null ? (
          <RollbackConfirmation
            busy={isRollbackBusy}
            review={review}
            onConfirm={() => onConfirm(review)}
            onCancel={onCancel}
          />
        ) : !isCurrentVersion ? (
          <div className="policy-history-actions">
            <button
              type="button"
              className="secondary-button"
              aria-label={`Rollback to version ${version.version}`}
              title={canWritePolicy ? undefined : 'Requires admin:policy:write'}
              disabled={!canWritePolicy || isRollbackBusy}
              onClick={onReview}
            >
              {isRollingBack ? 'Comparing' : 'Rollback'}
            </button>
          </div>
        ) : null}
      </div>
    </li>
  );
}

function RollbackConfirmation({
  busy,
  review,
  onConfirm,
  onCancel,
}: {
  busy: boolean;
  review: RollbackReview;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, []);
  return (
    <div
      className="policy-studio-confirmation"
      role="group"
      aria-labelledby="policy-rollback-heading"
    >
      <h4 id="policy-rollback-heading" ref={heading} tabIndex={-1}>
        {review.version === STARTING_POLICY
          ? 'Restore the starting policy?'
          : `Roll back to version ${review.version}?`}
      </h4>
      <PolicyComparison before={review.live} after={review.target} />
      <div className="rule-delete-confirmation">
        <button type="button" className="primary-button" disabled={busy} onClick={onConfirm}>
          {busy
            ? 'Rolling back'
            : review.version === STARTING_POLICY
              ? 'Confirm restore'
              : 'Confirm rollback'}
        </button>
        <button type="button" className="secondary-button" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}

/** The policy the gateway started with, shown where the history ends. */
function StartingPolicy({
  baseline,
  canWritePolicy,
  isBusy,
  isComparing,
  isLive,
  review,
  onReview,
  onConfirm,
  onCancel,
}: {
  baseline: PolicyBaseline;
  canWritePolicy: boolean;
  isBusy: boolean;
  isComparing: boolean;
  /** Nothing has changed since, so there is nothing to restore. */
  isLive: boolean;
  review: RollbackReview | null;
  onReview: () => void;
  onConfirm: (review: RollbackReview) => void;
  onCancel: () => void;
}) {
  return (
    <section className="policy-history-start" aria-labelledby="policy-history-start-heading">
      <h3 id="policy-history-start-heading">Starting policy</h3>
      <p className="policy-history-note">
        The policy this gateway started with, kept on {utcTime(baseline.created_at)} before anyone
        changed it. Version 1 is compared with it.
      </p>
      {review !== null ? (
        <RollbackConfirmation
          busy={isBusy}
          review={review}
          onConfirm={() => onConfirm(review)}
          onCancel={onCancel}
        />
      ) : !isLive ? (
        <div className="policy-history-actions">
          <button
            type="button"
            className="secondary-button"
            title={canWritePolicy ? undefined : 'Requires admin:policy:write'}
            disabled={!canWritePolicy || isBusy}
            onClick={onReview}
          >
            {isComparing ? 'Comparing' : 'Restore starting policy'}
          </button>
        </div>
      ) : null}
    </section>
  );
}

type VersionChangesState =
  | { kind: 'closed' }
  | { kind: 'loading' }
  | { kind: 'ready'; before: PolicyDocument; after: PolicyDocument }
  | { kind: 'unavailable'; message: string };

/** What one recorded version changed, compared with the version before it. */
function VersionChanges({ version }: { version: number }) {
  const [state, setState] = useState<VersionChangesState>({ kind: 'closed' });
  const requestRef = useRef(0);

  async function toggle() {
    const request = ++requestRef.current;
    if (state.kind !== 'closed') {
      setState({ kind: 'closed' });
      return;
    }
    setState({ kind: 'loading' });
    try {
      const [after, before] = await Promise.all([
        fetchPolicyVersion(version),
        version > 1 ? fetchPolicyVersion(version - 1) : fetchPolicyBaseline(),
      ]);
      if (request !== requestRef.current) return;
      if (after === null) {
        setState({ kind: 'unavailable', message: 'This version is no longer in the history.' });
      } else if (before === null) {
        setState({
          kind: 'unavailable',
          message:
            'The history does not hold the policy from before this version, so there is nothing to compare it with.',
        });
      } else {
        setState({ kind: 'ready', before, after });
      }
    } catch (error) {
      if (request !== requestRef.current) return;
      setState({
        kind: 'unavailable',
        message:
          error instanceof Error
            ? `Could not load this change: ${error.message}`
            : 'Could not load this change.',
      });
    }
  }

  const open = state.kind !== 'closed';
  return (
    <div className="policy-history-changes">
      <button
        type="button"
        className="secondary-button"
        aria-expanded={open}
        aria-label={`${open ? 'Hide' : 'Show'} what version ${version} changed`}
        onClick={() => {
          void toggle();
        }}
      >
        {open ? 'Hide changes' : 'What changed'}
      </button>
      {state.kind === 'loading' ? (
        <p role="status">Comparing with the version before</p>
      ) : null}
      {state.kind === 'unavailable' ? <p role="status">{state.message}</p> : null}
      {state.kind === 'ready' ? (
        <PolicyComparison before={state.before} after={state.after} basis="previous" />
      ) : null}
    </div>
  );
}

/** The change log as a spreadsheet: one row per version, newest first. */
export function policyHistoryCsv(versions: PolicyVersion[], exportedAt?: Date): string {
  const rows = [
    ['version', 'published_at', 'published_by', 'change', 'requested_by', 'approved_by', 'approved_at'],
  ];
  for (const version of versions) {
    const summary = version.diff_summary;
    const approved = summary.action === 'policy_approval_published' ? summary : null;
    const person = (who: { issuer: string; subject: string } | null | undefined) =>
      who?.subject ?? '';
    rows.push([
      String(version.version),
      version.created_at,
      version.actor,
      diffSummarySentence(summary),
      person(approved?.requested_by),
      person(approved?.approved_by),
      approved?.approved_at ?? '',
    ]);
  }
  return toCsv(exportedAt ? withExportTime(rows, exportedAt) : rows);
}

type RuleNames = ReadonlyMap<string, string>;
const NO_RULE_NAMES: RuleNames = new Map();

/** The id of the rule a version changed, when the sentence shows its name instead. */
function namedRuleId(summary: PolicyDiffSummary, ruleNames: RuleNames): string | null {
  switch (summary.action) {
    case 'rule_created':
    case 'rule_updated':
    case 'rule_deleted':
      return ruleNames.has(summary.rule_id) ? summary.rule_id : null;
    default:
      return null;
  }
}

/**
 * How a sentence names a rule: by the name it has in the live policy, in
 * quotes, or by its id when it has none there (or is no longer there).
 */
function ruleLabel(ruleId: string, ruleNames: RuleNames): string {
  const name = ruleNames.get(ruleId);
  return name === undefined ? ruleId : `\u201c${name}\u201d`;
}

function diffSummarySentence(summary: PolicyDiffSummary, ruleNames: RuleNames = NO_RULE_NAMES): string {
  switch (summary.action) {

    case 'policy_replaced':
      return 'Full policy replaced';
    case 'policy_draft_published':
      return 'Draft published';
    case 'policy_approval_published':
      return 'Approved change published';
    case 'policy_rolled_back':
      return `Rolled back to version ${summary.target_version}`;
    case 'rule_created':
      return `Rule ${ruleLabel(summary.rule_id, ruleNames)} created at position ${summary.position}`;
    case 'rule_updated':
      return ruleUpdatedSentence(ruleLabel(summary.rule_id, ruleNames), summary.changed_fields);
    case 'rule_deleted':
      return `Rule ${ruleLabel(summary.rule_id, ruleNames)} deleted from position ${summary.position}`;
    case 'rules_reordered':
      return 'Rules reordered';
  }
}

function ruleUpdatedSentence(ruleId: string, changedFields: string[]): string {
  if (changedFields.length === 0) {
    return `Rule ${ruleId} updated`;
  }

  return `Rule ${ruleId} updated (${changedFields.join(', ')} changed)`;
}

function diffActionLabel(action: PolicyDiffSummary['action']): string {
  switch (action) {

    case 'policy_replaced':
    case 'policy_draft_published':
    case 'policy_approval_published':
      return 'Policy';
    case 'policy_rolled_back':
      return 'Rollback';
    case 'rule_created':
      return 'Created';
    case 'rule_updated':
      return 'Updated';
    case 'rule_deleted':
      return 'Deleted';
    case 'rules_reordered':
      return 'Reordered';
  }
}

function diffActionBadgeClass(action: PolicyDiffSummary['action']): string {
  switch (action) {
    case 'policy_replaced':
    case 'policy_draft_published':
    case 'policy_approval_published':
    case 'rules_reordered':
      return 'neutral';
    case 'policy_rolled_back':
      return 'warning';
    case 'rule_created':
      return 'success';
    case 'rule_updated':
      return 'warning';
    case 'rule_deleted':
      return 'danger';
  }
}

function HistoryLoadErrorMessage({ error }: { error: HistoryViewError }) {
  if (error.kind === 'unauthorized') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Bearer token required</h3>
        <p>
          Paste a bearer token before viewing policy history. Open the{' '}
          <Link to="/">token panel</Link>.
        </p>
      </div>
    );
  }

  if (error.kind === 'forbidden') {
    return (
      <div className="error-panel alert error" role="alert">
        <h3>Policy permission required</h3>
        <p>This token is valid but does not include admin:policy:read.</p>
      </div>
    );
  }

  if (error.kind === 'history-unavailable') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Policy history unavailable</h3>
        <p>{error.message}</p>
      </div>
    );
  }

  return (
    <div
      className={`error-panel alert ${error.kind === 'bad-request' ? 'warning' : 'error'}`}
      role="alert"
    >
      <h3>{error.kind === 'bad-request' ? 'Invalid history query' : 'Request failed'}</h3>
      <p>{error.message}</p>
    </div>
  );
}

function PolicyWritePermissionNotice() {
  return (
    <p className="policy-history-note" role="note">
      You can read the history. Rolling back needs the admin:policy:write permission, which
      your sign-in does not have.
    </p>
  );
}

function RollbackErrorMessage({ error }: { error: HistoryViewError }) {
  if (error.kind === 'forbidden') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Policy write permission required</h3>
        <p>This token can read policy history but does not include admin:policy:write.</p>
      </div>
    );
  }

  if (error.kind === 'approval-required') {
    return (
      <div className="error-panel alert info" role="note">
        <h3>Not rolled back yet</h3>
        <p>{error.message}</p>
      </div>
    );
  }

  if (error.kind === 'policy-changed') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Policy changed</h3>
        <p>{error.message}</p>
      </div>
    );
  }

  if (error.kind === 'not-found') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Policy version not found</h3>
        <p>{error.message}</p>
      </div>
    );
  }

  if (error.kind === 'history-unavailable') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Policy history unavailable</h3>
        <p>{error.message}</p>
      </div>
    );
  }

  return (
    <div
      className={`error-panel alert ${error.kind === 'bad-request' ? 'warning' : 'error'}`}
      role="alert"
    >
      <h3>{error.kind === 'bad-request' ? 'Invalid rollback request' : 'Rollback failed'}</h3>
      <p>{error.message}</p>
    </div>
  );
}

function toHistoryLoadError(error: unknown): HistoryViewError {
  if (error instanceof AdminApiError) {
    if (error.status === 401) {
      return { kind: 'unauthorized', message: error.message };
    }
    if (error.status === 403) {
      return { kind: 'forbidden', message: error.message };
    }
    if (error.status === 404 && isHistoryUnavailableMessage(error.message)) {
      return { kind: 'history-unavailable', message: error.message };
    }
    if (error.status === 400) {
      return { kind: 'bad-request', message: error.message };
    }

    return { kind: 'generic', message: error.message };
  }

  if (error instanceof Error) {
    return {
      kind: 'network',
      message: `Network request failed: ${error.message}`,
    };
  }

  return { kind: 'network', message: 'Network request failed.' };
}

function toRollbackError(error: unknown): HistoryViewError {
  if (error instanceof AdminApiError) {
    if (error.status === 401) {
      return { kind: 'unauthorized', message: error.message };
    }
    if (error.status === 403) {
      return { kind: 'forbidden', message: error.message };
    }
    if (error.code === POLICY_APPROVAL_REQUIRED_REASON) {
      return {
        kind: 'approval-required',
        message:
          'A second person has to approve this rollback on the Approvals page. The live policy is unchanged.',
      };
    }
    if (error.status === 412 || error.status === 428) {
      return { kind: 'policy-changed', message: POLICY_CHANGED_MESSAGE };
    }
    if (error.status === 404 && isHistoryUnavailableMessage(error.message)) {
      return { kind: 'history-unavailable', message: error.message };
    }
    if (error.status === 404) {
      return { kind: 'not-found', message: error.message };
    }
    if (error.status === 400) {
      return { kind: 'bad-request', message: error.message };
    }

    return { kind: 'generic', message: error.message };
  }

  if (error instanceof Error) {
    return {
      kind: 'network',
      message: error.message,
    };
  }

  return { kind: 'network', message: 'Rollback request failed.' };
}

function isHistoryUnavailableMessage(message: string): boolean {
  return message.includes('policy history requires');
}
