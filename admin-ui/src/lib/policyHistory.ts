import { adminFetchJson, adminFetchJsonResponse } from './api';
import { adminApiUrl } from './config';
import type { PolicyDocument } from './policy';

export type PolicyHistoryPerson = Readonly<{ issuer: string; subject: string }>;

export type PolicyDiffSummary =
  | {
      action: 'policy_replaced';
    }
  | {
      action: 'policy_draft_published';
    }
  | {
      action: 'policy_approval_published';
      /** Absent on versions recorded before the gateway kept them. */
      requested_by?: PolicyHistoryPerson | null;
      approved_by?: PolicyHistoryPerson | null;
      /** When the approver decided; the version's own time is the publication. */
      approved_at?: string | null;
    }

  | {
      action: 'policy_rolled_back';
      target_version: number;
    }
  | {
      action: 'rule_created';
      rule_id: string;
      position: number;
    }
  | {
      action: 'rule_updated';
      rule_id: string;
      changed_fields: string[];
    }
  | {
      action: 'rule_deleted';
      rule_id: string;
      position: number;
    }
  | {
      action: 'rules_reordered';
      new_order: string[];
    };

export type PolicyVersion = {
  version: number;
  actor: string;
  created_at: string;
  diff_summary: PolicyDiffSummary;
  policy?: PolicyDocument;
};

/**
 * The policy the gateway started with, kept when its history was new. It is
 * not a version: nobody made it, and the first version is compared with it.
 */
export type PolicyBaseline = {
  created_at: string;
  policy?: PolicyDocument;
};

export type PolicyHistoryPage = {
  versions: PolicyVersion[];
  next_cursor: string | null;
  /** On the page that ends the history, where the gateway kept one. */
  baseline?: PolicyBaseline | null;
};

type FetchPolicyHistoryOptions = {
  cursor?: string;
  limit?: number;
};

type AdminFetchWithMetaOptions = Omit<RequestInit, 'headers'> & {
  headers?: Record<string, string>;
};

export async function fetchPolicyHistory(
  options: FetchPolicyHistoryOptions = {},
): Promise<PolicyHistoryPage> {
  const params = new URLSearchParams();
  if (options.cursor) {
    params.set('cursor', options.cursor);
  }
  if (typeof options.limit === 'number') {
    params.set('limit', String(options.limit));
  }

  const query = params.toString();
  return adminFetchJson<PolicyHistoryPage>(
    `${adminApiUrl('/policy/history')}${query ? `?${query}` : ''}`,
  );
}

/** The policy one version recorded, or null when that version is gone. */
export async function fetchPolicyVersion(version: number): Promise<PolicyDocument | null> {
  // Versions are listed newest first from below the cursor.
  const params = new URLSearchParams({
    cursor: String(version + 1),
    limit: '1',
    include_policy: 'true',
  });
  const page = await adminFetchJson<PolicyHistoryPage>(
    `${adminApiUrl('/policy/history')}?${params.toString()}`,
  );
  return page.versions.find((entry) => entry.version === version)?.policy ?? null;
}

/** The policy the history started from, or null where none was kept. */
export async function fetchPolicyBaseline(): Promise<PolicyDocument | null> {
  // No version is below 1, so this is the page that ends the history.
  const params = new URLSearchParams({ cursor: '1', limit: '1', include_policy: 'true' });
  const page = await adminFetchJson<PolicyHistoryPage>(
    `${adminApiUrl('/policy/history')}?${params.toString()}`,
  );
  return page.baseline?.policy ?? null;
}

/** Replace the live policy with a recorded one, exactly as it was recorded. */
export async function restorePolicy(
  policy: PolicyDocument,
  etag: string,
): Promise<{ historyAppendWarning: boolean }> {
  const response = await adminFetchJsonWithHeaders<PolicyDocument>(adminApiUrl('/policy'), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', 'If-Match': etag },
    body: JSON.stringify(policy),
  });
  return {
    historyAppendWarning:
      response.headers.get('X-GreenGateway-Policy-History-Warning') ===
      'policy_history_append_failed',
  };
}

export async function rollbackPolicy(
  version: number,
  etag: string,
): Promise<{
  policy: PolicyDocument;
  etag: string | null;
  historyAppendWarning: boolean;
}> {
  const response = await adminFetchJsonWithHeaders<PolicyDocument>(
    adminApiUrl(`/policy/rollback/${encodeURIComponent(String(version))}`),
    {
      method: 'POST',
      headers: {
        'If-Match': etag,
      },
    },
  );

  return {
    policy: response.value,
    etag: response.etag,
    historyAppendWarning:
      response.headers.get('X-GreenGateway-Policy-History-Warning') ===
      'policy_history_append_failed',
  };
}

// Rollback is a state-changing admin write, so it goes through the shared admin
// transport for the CSRF header instead of calling `fetch` directly.
async function adminFetchJsonWithHeaders<T>(
  input: string,
  options: AdminFetchWithMetaOptions = {},
): Promise<{
  value: T;
  etag: string | null;
  headers: Headers;
}> {
  const response = await adminFetchJsonResponse<T>(input, options);

  return {
    value: response.body,
    etag: response.etag,
    headers: response.headers,
  };
}
