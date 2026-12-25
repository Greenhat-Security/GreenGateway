import { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';

import { hasAdminPermission, useAdminCapabilities } from '../lib/adminCapabilities';
import { AdminApiError } from '../lib/api';
import { useKeepFocus } from '../lib/keepFocus';
import { fetchPolicy, type PolicyDocument } from '../lib/policy';
import {
  decidePolicyApproval,
  fetchPolicyApproval,
  fetchPolicyApprovals,
  POLICY_APPROVE_PERMISSION,
  publishPolicyApproval,
  type PolicyApproval,
  type PolicyApprovalDecision,
  type PolicyApprovalList,
  type PolicyApprovalPerson,
  type PolicyApprovalState,
  type PolicyApprovalWithPolicy,
} from '../lib/policyApprovals';
import { EventTime } from './EventTime';
import { PolicyComparison } from './PolicyComparison';
import { RuleWorkspaceNav } from './RuleWorkspaceNav';

type Act = PolicyApprovalDecision | 'publish';

// One request with the live policy it was compared with, read together.
type Review = Readonly<{
  approval: PolicyApprovalWithPolicy;
  live: PolicyDocument;
  stale: boolean;
}>;

const STATES: Readonly<Record<PolicyApprovalState, { label: string; badge: string }>> = {
  pending: { label: 'Waiting for approval', badge: 'warning' },
  approved: { label: 'Approved, not published', badge: 'success' },
  rejected: { label: 'Rejected', badge: 'danger' },
  withdrawn: { label: 'Withdrawn', badge: 'neutral' },
  published: { label: 'Published', badge: 'neutral' },
};

const DONE: Readonly<Record<Act, string>> = {
  approve: 'Approved. The change is not live until someone publishes it.',
  reject: 'Rejected. The live policy is unchanged.',
  withdraw: 'Withdrawn. The live policy is unchanged.',
  publish: 'Published. The change is live.',
};

/** Policy changes that need a second person, and what each would change. */
export function PolicyApprovalsView() {
  const [searchParams, setSearchParams] = useSearchParams();
  const selected = searchParams.get('request');
  const capabilities = useAdminCapabilities();
  const canWrite = hasAdminPermission(capabilities, 'admin:policy:write');
  const [list, setList] = useState<PolicyApprovalList | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [review, setReview] = useState<Review | null>(null);
  const [reviewError, setReviewError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [actError, setActError] = useState<string | null>(null);
  const [busy, setBusy] = useState<Act | null>(null);
  const page = useRef<HTMLElement>(null);
  const reviewHeading = useRef<HTMLHeadingElement>(null);
  const latestReview = useRef(0);
  useKeepFocus(page);

  const loadList = useCallback(async () => {
    try {
      setList(await fetchPolicyApprovals());
      setListError(null);
    } catch (error) {
      setList(null);
      setListError(listMessage(error));
    }
  }, []);

  // Reads the request and the live policy anew, so that nobody decides on a
  // comparison that has gone out of date.
  const loadReview = useCallback(async (id: string | null) => {
    latestReview.current += 1;
    const request = latestReview.current;
    setReview(null);
    setReviewError(null);
    if (id === null) return;
    try {
      const [approval, live] = await Promise.all([fetchPolicyApproval(id), fetchPolicy()]);
      if (request !== latestReview.current) return;
      setReview({
        approval,
        live: live.policy,
        stale: approval.stale || live.etag !== approval.base_etag,
      });
    } catch (error) {
      if (request !== latestReview.current) return;
      setReviewError(
        error instanceof AdminApiError && error.status === 404
          ? 'This request no longer exists. Requests are deleted some time after they are settled or expire.'
          : `The request could not be loaded. ${message(error)}`,
      );
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    void loadReview(selected);
  }, [loadReview, selected]);

  const reviewed = review?.approval.approval_id;
  useEffect(() => {
    if (reviewed !== undefined) reviewHeading.current?.focus();
  }, [reviewed]);

  function select(id: string | null) {
    setNotice(null);
    setActError(null);
    setSearchParams(id === null ? {} : { request: id });
  }

  async function act(kind: Act) {
    if (review === null || busy !== null) return;
    const id = review.approval.approval_id;
    setBusy(kind);
    setNotice(null);
    setActError(null);
    try {
      if (kind === 'publish') await publishPolicyApproval(id);
      else await decidePolicyApproval(id, kind);
      setNotice(DONE[kind]);
    } catch (error) {
      setActError(message(error));
    }
    // After a failure too: it can mean that the request or the live policy
    // is no longer what is on screen.
    await Promise.all([loadList(), loadReview(id)]);
    setBusy(null);
  }

  return (
    <main className="logs-page" ref={page}>
      <section className="panel logs-panel" aria-labelledby="policy-approvals-heading">
        <div className="section-heading logs-heading">
          <div>
            <h2 id="policy-approvals-heading">Changes needing a second person</h2>
          </div>
          {list ? (
            <span className="result-count">
              {list.approvals.length} {list.approvals.length === 1 ? 'request' : 'requests'}
            </span>
          ) : null}
        </div>

        <RuleWorkspaceNav />

        {list && !list.required ? (
          <div className="error-panel alert info">
            <p>
              Approval is turned off, so a policy change is published as soon as it is made. To
              need a second person for each change, set <code>POLICY_APPROVAL_REQUIRED=true</code>{' '}
              and restart the gateway. First make sure two people can sign in and one of them holds{' '}
              <code>{POLICY_APPROVE_PERMISSION}</code>.
            </p>
          </div>
        ) : null}
        {list && list.required ? (
          <div className="alert success" role="status">
            <strong>Approval is required on this gateway.</strong> Every policy change made
            through the gateway waits for a second person before it can be published (
            <code>POLICY_APPROVAL_REQUIRED=true</code>). A change made by editing files on the
            host is outside this control.
          </div>
        ) : null}
        {listError ? (
          <div className="error-panel alert error" role="alert">
            <p>{listError}</p>
          </div>
        ) : null}
        {notice ? (
          <div className="error-panel alert success" role="status">
            <p>{notice}</p>
          </div>
        ) : null}
        {actError ? (
          <div className="error-panel alert error" role="alert">
            <h3>That did not go through</h3>
            <p>{actError}</p>
          </div>
        ) : null}

        {selected !== null ? (
          <section className="policy-approval-review" aria-labelledby="policy-approval-heading">
            <div className="policy-history-entry-heading">
              <h3 id="policy-approval-heading" ref={reviewHeading} tabIndex={-1}>
                {review ? actionText(review.approval.action) : 'Requested change'}
              </h3>
              <button type="button" className="secondary-button" onClick={() => select(null)}>
                Close
              </button>
            </div>
            {reviewError ? (
              <div className="error-panel alert error" role="alert">
                <p>{reviewError}</p>
              </div>
            ) : null}
            {!review && !reviewError ? (
              <div className="loading-state" role="status">
                Loading the requested change
              </div>
            ) : null}
            {review ? (
              <ReviewBody review={review} canWrite={canWrite} busy={busy} onAct={act} />
            ) : null}
          </section>
        ) : null}

        {!list && !listError ? (
          <div className="loading-state" role="status">
            Loading requests
          </div>
        ) : null}
        {list && list.approvals.length === 0 ? (
          <div className="empty-state">No policy change is waiting for approval.</div>
        ) : null}
        {list && list.approvals.length > 0 ? (
          <div className="table-scroll">
            <table className="logs-table stack-table">
              <thead>
                <tr>
                  <th>Change</th>
                  <th>State</th>
                  <th>Requested by</th>
                  <th>Requested</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {list.approvals.map((approval) => (
                  <tr key={approval.approval_id}>
                    <td data-label="Change">{actionText(approval.action)}</td>
                    <td data-label="State">
                      <StateBadge approval={approval} />
                    </td>
                    <td data-label="Requested by">
                      {approval.requested_by.subject}
                      {approval.requested_by_caller ? ' (you)' : ''}
                    </td>
                    <td data-label="Requested">
                      <EventTime value={approval.created_at} />
                    </td>
                    <td data-label="Actions">
                      <button
                        type="button"
                        className="secondary-button row-action-button"
                        aria-label={`Review the change ${approval.requested_by.subject} requested at ${approval.created_at}`}
                        aria-pressed={selected === approval.approval_id}
                        disabled={busy !== null}
                        onClick={() => select(approval.approval_id)}
                      >
                        Review
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
    </main>
  );
}

function ReviewBody({
  review,
  canWrite,
  busy,
  onAct,
}: {
  review: Review;
  canWrite: boolean;
  busy: Act | null;
  onAct: (kind: Act) => Promise<void>;
}) {
  const { approval, live, stale } = review;
  const open = approval.state === 'pending' || approval.state === 'approved';
  const button = (kind: Act, label: string, className: string) => (
    <button
      type="button"
      className={className}
      disabled={busy !== null}
      onClick={() => {
        void onAct(kind);
      }}
    >
      {busy === kind ? 'Working' : label}
    </button>
  );
  const mayApprove = approval.state === 'pending' && approval.caller_may_decide && !stale;
  return (
    <>
      <dl className="policy-history-meta">
        <div>
          <dt>State</dt>
          <dd>
            <StateBadge approval={approval} />
          </dd>
        </div>
        <Person label="Requested by" person={approval.requested_by} />
        {approval.decided_by ? <Person label="Decided by" person={approval.decided_by} /> : null}
        {open ? (
          <div>
            <dt>Expires</dt>
            <dd>
              <EventTime value={approval.expires_at} />
            </dd>
          </div>
        ) : null}
      </dl>
      {open && stale ? (
        <div className="error-panel alert warning" role="note">
          <p>
            The live policy has changed since this was requested, so it can no longer be approved
            or published. Make the change again on the live policy.
          </p>
        </div>
      ) : null}
      {open && !stale ? <PolicyComparison before={live} after={approval.policy} /> : null}
      {open ? (
        <details>
          <summary>The whole requested policy</summary>
          <pre className="policy-approval-json">{JSON.stringify(approval.policy, null, 2)}</pre>
        </details>
      ) : null}
      {approval.state === 'pending' && !approval.caller_may_decide ? (
        <p className="rule-hint">
          {approval.requested_by_caller
            ? 'You requested this, so another person has to approve it.'
            : `Approving needs a signed-in person who holds ${POLICY_APPROVE_PERMISSION}.`}
        </p>
      ) : null}
      {open ? (
        <div className="session-actions">
          {mayApprove ? button('approve', 'Approve', 'primary-button') : null}
          {approval.state === 'approved' && canWrite && !stale
            ? button('publish', 'Publish', 'primary-button')
            : null}
          {approval.caller_may_decide ? button('reject', 'Reject', 'secondary-button') : null}
          {approval.requested_by_caller && canWrite
            ? button('withdraw', 'Withdraw request', 'secondary-button')
            : null}
        </div>
      ) : null}
    </>
  );
}

function Person({ label, person }: { label: string; person: PolicyApprovalPerson }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd title={person.issuer}>{person.subject}</dd>
    </div>
  );
}

function StateBadge({ approval }: { approval: PolicyApproval }) {
  const open = approval.state === 'pending' || approval.state === 'approved';
  const state =
    open && approval.stale
      ? { label: 'Out of date', badge: 'neutral' }
      : (STATES[approval.state] ?? { label: approval.state, badge: 'neutral' });
  return <span className={`badge ${state.badge}`}>{state.label}</span>;
}

const ACTIONS: Readonly<Record<string, string>> = {
  policy_replaced: 'Replace the policy',
  policy_rolled_back: 'Roll back to an earlier version',
  policy_draft_published: 'Publish a draft',
  rule_created: 'Add a rule',
  rule_updated: 'Change a rule',
  rule_deleted: 'Delete a rule',
  rules_reordered: 'Reorder the rules',
};

function actionText(action: string): string {
  return Object.hasOwn(ACTIONS, action) ? ACTIONS[action] : action.replaceAll('_', ' ');
}

function listMessage(error: unknown): string {
  if (error instanceof AdminApiError && error.status === 403) {
    return 'Reading requests needs admin:policy:read.';
  }
  if (error instanceof AdminApiError && error.status === 401) {
    return 'Sign in to see policy changes that need approval.';
  }
  return `The requests could not be loaded. ${message(error)}`;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : 'The request failed.';
}
