import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  AdminOperationReplayedError,
  CallerOperationIntent,
} from './api';
import { clearMemoryToken, setMemoryToken } from './auth';
import {
  createToken,
  fetchTokens,
  getToken,
  revokeToken,
  rotateToken,
} from './tokens';

afterEach(() => {
  vi.unstubAllGlobals();
  clearMemoryToken();
});

describe('tokens API client', () => {
  it('lists tokens with auth headers and pagination query params', async () => {
    setMemoryToken('admin-token');
    const fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');

      expect(url.pathname).toBe('/v1/admin/tokens');
      expect(url.searchParams.get('cursor')).toBe('opaque cursor');
      expect(url.searchParams.get('limit')).toBe('25');
      expect(requestHeader(init?.headers, 'Authorization')).toBe(
        'Bearer admin-token',
      );

      return Promise.resolve(
        jsonResponse(200, {
          tokens: [tokenRecord({ id: 'tok_1' })],
          next_cursor: 'next-page',
        }),
      );
    });
    vi.stubGlobal('fetch', fetch);

    const page = await fetchTokens('opaque cursor', 25);

    expect(page.tokens[0].id).toBe('tok_1');
    expect(page.next_cursor).toBe('next-page');
  });

  it('creates tokens with scopes and optional expiry', async () => {
    const fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');

      expect(url.pathname).toBe('/v1/admin/tokens');
      expect(init?.method).toBe('POST');
      expect(requestHeader(init?.headers, 'Content-Type')).toBe(
        'application/json',
      );
      expect(JSON.parse(String(init?.body))).toEqual({
        name: 'nightly export',
        scopes: ['admin:tokens:read', 'admin:tokens:write'],
        expires_at: '2026-12-31T00:00:00.000Z',
      });

      return Promise.resolve(
        jsonResponse(201, {
          plaintext_token: 'ggw_plaintext_created',
          plaintext_token_notice:
            'Save this token now; the plaintext will not be shown again.',
          token: tokenRecord({ id: 'tok_created' }),
        }),
      );
    });
    vi.stubGlobal('fetch', fetch);

    const created = await createToken(
      ' nightly export ',
      ['admin:tokens:read', 'admin:tokens:write'],
      '2026-12-31T00:00:00.000Z',
      new CallerOperationIntent(),
    );

    expect(created.plaintext_token).toBe('ggw_plaintext_created');
    expect(created.token.id).toBe('tok_created');
  });

  it('gets, revokes, and rotates a token by encoded id', async () => {
    const calls: Array<{ path: string; method: string | undefined }> = [];
    const fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      calls.push({ path: url.pathname, method: init?.method });

      if (url.pathname === '/v1/admin/tokens/tok%2F1' && !init?.method) {
        return Promise.resolve(jsonResponse(200, tokenRecord({ id: 'tok/1' })));
      }
      if (url.pathname === '/v1/admin/tokens/tok%2F1' && init?.method === 'DELETE') {
        return Promise.resolve(
          jsonResponse(
            200,
            tokenRecord({
              id: 'tok/1',
              revoked_at: '2026-07-04T12:00:00Z',
            }),
          ),
        );
      }
      if (
        url.pathname === '/v1/admin/tokens/tok%2F1/rotate' &&
        init?.method === 'POST'
      ) {
        return Promise.resolve(
          jsonResponse(200, {
            plaintext_token: 'ggw_plaintext_rotated',
            plaintext_token_notice:
              'Save this token now; the plaintext will not be shown again.',
            token: tokenRecord({ id: 'tok/1', token_prefix: 'ggw_rotated' }),
          }),
        );
      }

      return Promise.reject(new Error(`unexpected fetch: ${url.pathname}`));
    });
    vi.stubGlobal('fetch', fetch);

    await expect(getToken('tok/1')).resolves.toMatchObject({ id: 'tok/1' });
    await expect(revokeToken('tok/1')).resolves.toMatchObject({
      revoked_at: '2026-07-04T12:00:00Z',
    });
    await expect(rotateToken('tok/1', new CallerOperationIntent())).resolves.toMatchObject({
      plaintext_token: 'ggw_plaintext_rotated',
      token: { token_prefix: 'ggw_rotated' },
    });
    expect(calls).toEqual([
      { path: '/v1/admin/tokens/tok%2F1', method: undefined },
      { path: '/v1/admin/tokens/tok%2F1', method: 'DELETE' },
      { path: '/v1/admin/tokens/tok%2F1/rotate', method: 'POST' },
    ]);
  });

  it('issues and rotates under a caller key and explains a replay that cannot return the secret', async () => {
    const sent: Array<{ path: string; method?: string; key: string | null }> = [];
    let answer: 'created' | 'unavailable' | 'receipt' = 'created';
    const fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const key = requestHeader(init?.headers, 'Idempotency-Key');
      sent.push({ path: url.pathname, method: init?.method, key });
      if (answer === 'unavailable') {
        return Promise.resolve(
          jsonResponse(503, { error: { code: 'unavailable', message: 'try again' } }),
        );
      }
      if (answer === 'receipt') {
        const rotate = url.pathname.endsWith('/rotate');
        return Promise.resolve(
          jsonResponse(200, {
            operation_id: key,
            operation: rotate ? 'service_token.rotate' : 'service_token.issue',
            resource_id: 'tok_receipt',
            revision: null,
            committed_at: '2026-12-03T10:00:00Z',
            secret_returned: false,
          }),
        );
      }
      return Promise.resolve(
        jsonResponse(url.pathname.endsWith('/rotate') ? 200 : 201, {
          plaintext_token: 'ggw_plaintext_keyed',
          plaintext_token_notice: 'Save this token now.',
          token: tokenRecord({ id: 'tok_keyed' }),
        }),
      );
    });
    vi.stubGlobal('fetch', fetch);

    const issue = new CallerOperationIntent();
    await createToken('', ['admin:tokens:read'], undefined, issue);
    answer = 'unavailable';
    await expect(createToken('', ['admin:tokens:read'], undefined, issue)).rejects.toMatchObject({
      status: 503,
    });
    // The identical request resubmitted after the 5xx keeps its key.
    answer = 'receipt';
    const issueReplay = await createToken('', ['admin:tokens:read'], undefined, issue).catch(
      (error: unknown) => error,
    );
    expect(issueReplay).toBeInstanceOf(AdminOperationReplayedError);
    expect((issueReplay as AdminOperationReplayedError).receipt).toMatchObject({
      resourceId: 'tok_receipt',
      secretReturned: false,
    });
    expect((issueReplay as Error).message).toBe(
      'The token was issued, but its secret cannot be shown again. Revoke token tok_receipt and issue a new one.',
    );

    const rotate = new CallerOperationIntent();
    const rotateReplay = await rotateToken('tok/1', rotate).catch((error: unknown) => error);
    expect(rotateReplay).toBeInstanceOf(AdminOperationReplayedError);
    expect((rotateReplay as Error).message).toBe(
      'The token was rotated, but its new secret cannot be shown again. Rotate token tok_receipt again or revoke it.',
    );

    const pattern = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
    expect(sent.map(({ path, method }) => ({ path, method }))).toEqual([
      { path: '/v1/admin/tokens', method: 'POST' },
      { path: '/v1/admin/tokens', method: 'POST' },
      { path: '/v1/admin/tokens', method: 'POST' },
      { path: '/v1/admin/tokens/tok%2F1/rotate', method: 'POST' },
    ]);
    for (const { key } of sent) {
      expect(key).toMatch(pattern);
    }
    // The first issue succeeded, so its key was dropped; the retry after the
    // 503 reused the second key; the rotation has its own.
    expect(sent[1].key).not.toBe(sent[0].key);
    expect(sent[2].key).toBe(sent[1].key);
    expect(sent[3].key).not.toBe(sent[2].key);
  });

  it('revokes a token without a caller key', async () => {
    const fetch = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      expect(requestHeader(init?.headers, 'Idempotency-Key')).toBeNull();
      return Promise.resolve(jsonResponse(200, tokenRecord({ revoked_at: '2026-07-04T12:00:00Z' })));
    });
    vi.stubGlobal('fetch', fetch);

    await revokeToken('tok_active');
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

function tokenRecord(overrides: Record<string, unknown> = {}) {
  return {
    id: 'tok_active',
    token_prefix: 'ggw_1234567890',
    scopes: ['admin:tokens:read'],
    created_by: 'admin@example.test',
    created_at: '2026-07-04T10:00:00Z',
    ...overrides,
  };
}

function requestHeader(
  headers: HeadersInit | undefined,
  name: string,
): string | null {
  if (!headers) {
    return null;
  }
  if (headers instanceof Headers) {
    return headers.get(name);
  }
  if (Array.isArray(headers)) {
    return headers.find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1] ?? null;
  }

  return headers[name] ?? null;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
    },
  });
}
