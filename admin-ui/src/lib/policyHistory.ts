import { adminFetchJson, adminFetchJsonResponse } from './api';
import { adminApiUrl } from './config';
import type { PolicyDocument } from './policy';

export type PolicyDiffSummary =
  | {
      action: 'policy_replaced';
    }
  | {
      action: 'policy_draft_published';
    }
  | {
      action: 'policy_approval_published';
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

export type PolicyHistoryPage = {
  versions: PolicyVersion[];
  next_cursor: string | null;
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
