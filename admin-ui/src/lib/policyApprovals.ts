import { adminFetchJson } from './api';
import { adminApiUrl } from './config';
import type { PolicyDocument } from './policy';

export const POLICY_APPROVE_PERMISSION = 'admin:policy:approve';
export const POLICY_APPROVAL_REQUIRED_REASON = 'policy_approval_required';

export type PolicyApprovalState = 'pending' | 'approved' | 'rejected' | 'withdrawn' | 'published';

export type PolicyApprovalPerson = Readonly<{ issuer: string; subject: string }>;

/** A policy change waiting for, or settled by, a second person. */
export type PolicyApproval = Readonly<{
  approval_id: string;
  state: PolicyApprovalState;
  action: string;
  requested_by: PolicyApprovalPerson;
  decided_by: PolicyApprovalPerson | null;
  base_etag: string;
  candidate_etag: string;
  created_at: string;
  decided_at: string | null;
  published_at: string | null;
  expires_at: string;
  /** The live policy is no longer the one the change was asked against. */
  stale: boolean;
  requested_by_caller: boolean;
  caller_may_decide: boolean;
}>;

export type PolicyApprovalWithPolicy = PolicyApproval & Readonly<{ policy: PolicyDocument }>;

export type PolicyApprovalList = Readonly<{
  /** Whether this deployment requires a second person at all. */
  required: boolean;
  approvals: readonly PolicyApproval[];
}>;

export type PolicyApprovalDecision = 'approve' | 'reject' | 'withdraw';

export function fetchPolicyApprovals(): Promise<PolicyApprovalList> {
  return adminFetchJson<PolicyApprovalList>(adminApiUrl('/policy/approvals'));
}

export function fetchPolicyApproval(id: string): Promise<PolicyApprovalWithPolicy> {
  return adminFetchJson<PolicyApprovalWithPolicy>(approvalUrl(id));
}

export function decidePolicyApproval(
  id: string,
  decision: PolicyApprovalDecision,
): Promise<PolicyApproval> {
  return adminFetchJson<PolicyApproval>(`${approvalUrl(id)}/decision`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ decision }),
  });
}

/** Publish an approved change exactly as it was approved. */
export async function publishPolicyApproval(id: string): Promise<void> {
  await adminFetchJson<PolicyDocument>(`${approvalUrl(id)}/publish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
}

function approvalUrl(id: string): string {
  return adminApiUrl(`/policy/approvals/${encodeURIComponent(id)}`);
}
