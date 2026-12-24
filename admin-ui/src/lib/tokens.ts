import {
  adminFetchJson,
  AdminOperationReplayedError,
  type CallerOperationIntent,
} from './api';
import { adminApiUrl } from './config';

export type TokenRecord = {
  id: string;
  // Absent from a token issued without one.
  name?: string | null;
  token_prefix: string;
  scopes: string[];
  created_by: string;
  created_at: string;
  expires_at?: string | null;
  last_used_at?: string | null;
  revoked_at?: string | null;
};

export type TokenPage = {
  tokens: TokenRecord[];
  next_cursor: string | null;
};

export type CreatedToken = {
  plaintext_token: string;
  plaintext_token_notice: string;
  token: TokenRecord;
};

export function fetchTokens(
  cursor?: string,
  limit?: number,
): Promise<TokenPage> {
  const params = new URLSearchParams();
  if (cursor) {
    params.set('cursor', cursor);
  }
  if (typeof limit === 'number') {
    params.set('limit', String(limit));
  }

  const query = params.toString();
  return adminFetchJson<TokenPage>(
    `${adminApiUrl('/tokens')}${query ? `?${query}` : ''}`,
  );
}

export async function createToken(
  name: string,
  scopes: string[],
  expiresAt: string | undefined,
  intent: CallerOperationIntent,
): Promise<CreatedToken> {
  const body: { name?: string; scopes: string[]; expires_at?: string } = { scopes };
  if (name.trim()) {
    body.name = name.trim();
  }
  if (expiresAt) {
    body.expires_at = expiresAt;
  }

  const url = adminApiUrl('/tokens');
  try {
    const created = await adminFetchJson<CreatedToken>(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
      idempotencyKey: intent.keyFor(JSON.stringify(['POST', url, '', body])),
    });
    intent.settle();
    return created;
  } catch (error) {
    intent.settle(error);
    // A receipt carries no secret, so the issued token cannot be used.
    if (error instanceof AdminOperationReplayedError) {
      throw new AdminOperationReplayedError(
        error.receipt,
        `The token was issued, but its secret cannot be shown again. Revoke token ${error.receipt.resourceId} and issue a new one.`,
      );
    }
    throw error;
  }
}

export function getToken(id: string): Promise<TokenRecord> {
  return adminFetchJson<TokenRecord>(
    adminApiUrl(`/tokens/${encodeURIComponent(id)}`),
  );
}

export function revokeToken(id: string): Promise<TokenRecord> {
  return adminFetchJson<TokenRecord>(
    adminApiUrl(`/tokens/${encodeURIComponent(id)}`),
    {
      method: 'DELETE',
    },
  );
}

export async function rotateToken(
  id: string,
  intent: CallerOperationIntent,
): Promise<CreatedToken> {
  const url = adminApiUrl(`/tokens/${encodeURIComponent(id)}/rotate`);
  try {
    const rotated = await adminFetchJson<CreatedToken>(url, {
      method: 'POST',
      idempotencyKey: intent.keyFor(JSON.stringify(['POST', url, '', null])),
    });
    intent.settle();
    return rotated;
  } catch (error) {
    intent.settle(error);
    // A receipt carries no secret, so the rotated token cannot be used.
    if (error instanceof AdminOperationReplayedError) {
      throw new AdminOperationReplayedError(
        error.receipt,
        `The token was rotated, but its new secret cannot be shown again. Rotate token ${error.receipt.resourceId} again or revoke it.`,
      );
    }
    throw error;
  }
}
