import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { Buffer } from 'node:buffer';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { clearMemoryToken, setMemoryToken } from '../lib/auth';
import type { PolicyDocument } from '../lib/policy';
import { PolicyHistoryView, policyHistoryCsv } from './PolicyHistoryView';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  clearMemoryToken();
});

describe('policyHistoryCsv', () => {
  it('writes one row per version with who asked and who approved', () => {
    const lines = policyHistoryCsv([
      {
        version: 3,
        actor: 'bob',
        created_at: '2026-12-01T10:00:00Z',
        diff_summary: {
          action: 'policy_approval_published',
          requested_by: { issuer: 'https://id.example.test', subject: 'alice' },
          approved_by: { issuer: 'https://id.example.test', subject: 'bob' },
          approved_at: '2026-12-01T09:59:00Z',
        },
      },
      { version: 2, actor: 'alice', created_at: '2026-11-30T10:00:00Z', diff_summary: { action: 'rules_reordered', new_order: [] } },
    ])
      .trimEnd()
      .split('\r\n');
    expect(lines[0]).toBe('version,published_at,published_by,change,requested_by,approved_by,approved_at');
    expect(lines[1]).toContain('3,2026-12-01T10:00:00Z,bob,');
    expect(lines[1]).toContain(',alice,bob,2026-12-01T09:59:00Z');
    expect(lines[2]).toBe('2,2026-11-30T10:00:00Z,alice,Rules reordered,,,');
  });
});

describe('PolicyHistoryView', () => {
  it('names a rule by the name it has in the live policy, and keeps its id beside it', async () => {
    vi.stubGlobal(
      'fetch',
      policyHistoryFetchMock({
        policy: policyDocument({
          rules: [
            {
              id: 'rule-b9dba8d6',
              action: 'deny',
              path: '/internal/**',
              metadata: { name: 'Keep internal paths private' },
            },
          ],
        }),
        pages: [
          {
            versions: [
              historyVersion(3, { action: 'rule_updated', rule_id: 'rule-b9dba8d6', changed_fields: ['path'] }),
              historyVersion(2, { action: 'rule_deleted', rule_id: 'rule-gone', position: 1 }),
            ],
            next_cursor: null,
          },
        ],
      }).fetch,
    );

    renderPolicyHistoryView();

    const named = await screen.findByText('Rule \u201cKeep internal paths private\u201d updated (path changed)');
    expect(named.parentElement?.textContent).toContain('Rule ID rule-b9dba8d6');
    // A rule the live policy no longer holds has only its id.
    expect(screen.getByText('Rule rule-gone deleted from position 1')).toBeTruthy();
  });

  it('renders a timeline sentence for every policy history action variant', async () => {
    vi.stubGlobal(
      'fetch',
      policyHistoryFetchMock({
        policy: policyDocument(),
        pages: [
          {
            versions: [
              historyVersion(7, {
                action: 'policy_replaced',
              }),
              historyVersion(6, {
                action: 'policy_rolled_back',
                target_version: 4,
              }),
              historyVersion(5, {
                action: 'rule_created',
                rule_id: 'support-read',
                position: 3,
              }),
              historyVersion(4, {
                action: 'rule_updated',
                rule_id: 'support-read',
                changed_fields: ['path', 'action'],
              }),
              historyVersion(3, {
                action: 'rule_deleted',
                rule_id: 'legacy-rule',
                position: 2,
              }),
              historyVersion(2, {
                action: 'rules_reordered',
                new_order: ['support-read', 'legacy-rule'],
              }),
            ],
            next_cursor: null,
          },
        ],
      }).fetch,
    );

    renderPolicyHistoryView();

    expect(await screen.findByText('Full policy replaced')).toBeTruthy();
    expect(screen.getByText('Rolled back to version 4')).toBeTruthy();
    expect(screen.getByText('Rule support-read created at position 3')).toBeTruthy();
    expect(
      screen.getByText('Rule support-read updated (path, action changed)'),
    ).toBeTruthy();
    expect(screen.getByText('Rule legacy-rule deleted from position 2')).toBeTruthy();
    expect(screen.getByText('Rules reordered')).toBeTruthy();
  });

  it('shows what a version changed, compared with the version before it', async () => {
    const withAuditor = policyDocument({
      roles: { admin: { permissions: ['*'] }, auditor: { permissions: ['admin:audit:read'] } },
    });
    vi.stubGlobal(
      'fetch',
      policyHistoryFetchMock({
        policy: withAuditor,
        versionPolicies: { 1: policyDocument(), 2: withAuditor },
        pages: [
          {
            versions: [
              historyVersion(2, {
                action: 'policy_approval_published',
                requested_by: { issuer: 'https://idp.example', subject: 'dana' },
                approved_by: { issuer: 'https://idp.example', subject: 'lee' },
                approved_at: '2026-01-02T03:04:05Z',
              }),
              historyVersion(1, { action: 'policy_replaced' }),
            ],
            next_cursor: null,
          },
        ],
      }).fetch,
    );

    renderPolicyHistoryView();

    // An approved change names its approver for as long as the history lasts.
    expect(await screen.findByText('Approved by')).toBeTruthy();
    expect(screen.getByText('lee')).toBeTruthy();
    // Approving and publishing are two steps at two times.
    expect(screen.getByText(/^at 2026-01-02 03:04:05 UTC\. .* then published it at/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Show what version 2 changed' }));
    expect(await screen.findByText(/Compared with the version before:/)).toBeTruthy();
    expect(screen.getByText(/auditor/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Hide what version 2 changed' }));
    expect(screen.queryByText(/Compared with the version before:/)).toBeNull();
  });

  it('compares version 1 with the starting policy and offers to restore it', async () => {
    const starting = policyDocument({ default_action: 'allow' });
    const fetcher = policyHistoryFetchMock({
      policy: policyDocument(),
      versionPolicies: { 1: policyDocument() },
      baseline: starting,
      pages: [
        {
          versions: [historyVersion(1, { action: 'policy_replaced' })],
          next_cursor: null,
          baseline: { created_at: '2026-07-01T00:00:00Z' },
        },
      ],
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderPolicyHistoryView();

    expect(await screen.findByRole('heading', { name: 'Starting policy' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Show what version 1 changed' }));
    expect(await screen.findByText(/Compared with the version before:/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Restore starting policy' }));
    expect(await screen.findByText('Restore the starting policy?')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Confirm restore' }));

    expect(await screen.findByText('Starting policy restored.')).toBeTruthy();
    // Restoring replaces the live policy with the kept one, over the policy compared.
    expect(fetcher.replaced).toEqual([{ ifMatch: '"etag-initial"', policy: starting }]);
  });

  it('says so when the history holds nothing to compare a version with', async () => {
    vi.stubGlobal(
      'fetch',
      policyHistoryFetchMock({
        policy: policyDocument(),
        versionPolicies: { 1: policyDocument() },
        pages: [{ versions: [historyVersion(1, { action: 'policy_replaced' })], next_cursor: null }],
      }).fetch,
    );

    renderPolicyHistoryView();

    fireEvent.click(await screen.findByRole('button', { name: 'Show what version 1 changed' }));
    expect(
      await screen.findByText(/does not hold the policy from before this version/),
    ).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'Starting policy' })).toBeNull();
  });

  it('loads the next history page and appends entries to the timeline', async () => {
    const fetcher = policyHistoryFetchMock({
      policy: policyDocument(),
      pages: [
        {
          versions: [
            historyVersion(8, {
              action: 'rule_updated',
              rule_id: 'first-page',
              changed_fields: ['enabled'],
            }),
          ],
          next_cursor: '8',
        },
        {
          versions: [
            historyVersion(7, {
              action: 'rule_deleted',
              rule_id: 'second-page',
              position: 1,
            }),
          ],
          next_cursor: null,
        },
      ],
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderPolicyHistoryView();

    expect(await screen.findByText('Rule first-page updated (enabled changed)')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));

    expect(await screen.findByText('Rule second-page deleted from position 1')).toBeTruthy();
    expect(fetcher.historyQueries).toContain('cursor=8&limit=20');
  });

  it('rolls back with a fresh current policy ETag and refreshes the first history page', async () => {
    const fetcher = policyHistoryFetchMock({
      policy: policyDocument(),
      policyEtags: ['"etag-stale"', '"etag-current"', '"etag-after-rollback"'],
      pages: [
        {
          versions: [
            historyVersion(5, {
              action: 'rule_updated',
              rule_id: 'support-read',
              changed_fields: ['path'],
            }),
            historyVersion(4, {
              action: 'policy_replaced',
            }),
          ],
          next_cursor: null,
        },
        {
          versions: [
            historyVersion(6, {
              action: 'policy_rolled_back',
              target_version: 4,
            }),
            historyVersion(5, {
              action: 'rule_updated',
              rule_id: 'support-read',
              changed_fields: ['path'],
            }),
            historyVersion(4, {
              action: 'policy_replaced',
            }),
          ],
          next_cursor: null,
        },
      ],
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderPolicyHistoryView();

    fireEvent.click(await screen.findByRole('button', { name: 'Rollback to version 4' }));
    // Nothing is sent before the changes were shown and confirmed.
    expect(await screen.findByText('Role auditor')).toBeTruthy();
    expect(fetcher.rollbackHeaders).toEqual([]);
    fireEvent.click(screen.getByRole('button', { name: 'Confirm rollback' }));

    await waitFor(() => {
      expect(fetcher.rollbackHeaders).toEqual(['"etag-current"']);
    });
    expect(await screen.findByText('Rollback applied.')).toBeTruthy();
    expect(screen.getByText('Rolled back to version 4')).toBeTruthy();
  });

  it('surfaces a rollback history append warning as a non-fatal warning', async () => {
    const fetcher = policyHistoryFetchMock({
      policy: policyDocument(),
      policyEtags: ['"etag-stale"', '"etag-current"', '"etag-after-rollback"'],
      pages: [
        {
          versions: [
            historyVersion(3, {
              action: 'rule_updated',
              rule_id: 'changed-rule',
              changed_fields: ['methods'],
            }),
            historyVersion(2, {
              action: 'policy_replaced',
            }),
          ],
          next_cursor: null,
        },
        {
          versions: [
            historyVersion(4, {
              action: 'policy_rolled_back',
              target_version: 2,
            }),
            historyVersion(3, {
              action: 'rule_updated',
              rule_id: 'changed-rule',
              changed_fields: ['methods'],
            }),
          ],
          next_cursor: null,
        },
      ],
      rollbackWarning: true,
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderPolicyHistoryView();

    fireEvent.click(await screen.findByRole('button', { name: 'Rollback to version 2' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm rollback' }));

    expect(
      await screen.findByText(
        'Rollback applied, but it could not be recorded in version history.',
      ),
    ).toBeTruthy();
    expect(fetcher.rollbackHeaders).toEqual(['"etag-current"']);
  });

  it('shows the refresh-and-retry message when rollback hits a stale policy ETag response', async () => {
    const fetcher = policyHistoryFetchMock({
      policy: policyDocument(),
      policyEtags: ['"etag-stale"', '"etag-current"'],
      pages: [
        {
          versions: [
            historyVersion(2, {
              action: 'rule_created',
              rule_id: 'new-rule',
              position: 0,
            }),
            historyVersion(1, {
              action: 'policy_replaced',
            }),
          ],
          next_cursor: null,
        },
      ],
      rollbackStatus: 412,
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderPolicyHistoryView();

    fireEvent.click(await screen.findByRole('button', { name: 'Rollback to version 1' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm rollback' }));

    expect(
      await screen.findByText('Policy changed since this page loaded — refresh and retry.'),
    ).toBeTruthy();
  });

  it('cancels a rollback without sending it, and says when one waits for approval', async () => {
    const fetcher = policyHistoryFetchMock({
      policy: policyDocument(),
      pages: [
        {
          versions: [
            historyVersion(2, { action: 'policy_draft_published' }),
            historyVersion(1, { action: 'policy_approval_published' }),
          ],
          next_cursor: null,
        },
      ],
      rollbackStatus: 409,
      rollbackBody: {
        error: 'policy change needs approval',
        reason: 'policy_approval_required',
        approval: { approval_id: `pa_${'a'.repeat(32)}`, state: 'pending' },
      },
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderPolicyHistoryView();

    expect(await screen.findByText('Draft published')).toBeTruthy();
    expect(screen.getByText('Approved change published')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Rollback to version 1' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('button', { name: 'Confirm rollback' })).toBeNull();
    expect(fetcher.rollbackHeaders).toEqual([]);

    fireEvent.click(screen.getByRole('button', { name: 'Rollback to version 1' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm rollback' }));
    expect(await screen.findByText('Not rolled back yet')).toBeTruthy();
    expect(screen.queryByText('Rollback applied.')).toBeNull();
  });

  it('renders read-only principals without enabled rollback controls', async () => {
    vi.stubGlobal(
      'fetch',
      policyHistoryFetchMock({
      canWrite: false,
        policy: policyDocument({
          roles: {
            reader: { permissions: ['admin:policy:read'] },
          },
        }),
        pages: [
          {
            versions: [
              historyVersion(2, {
                action: 'rule_updated',
                rule_id: 'read-only',
                changed_fields: ['enabled'],
              }),
              historyVersion(1, {
                action: 'policy_replaced',
              }),
            ],
            next_cursor: null,
          },
        ],
      }).fetch,
    );

    renderPolicyHistoryView({ token: jwtWithRoles(['reader']) });

    expect(await screen.findByText(/Rolling back needs the admin:policy:write permission/)).toBeTruthy();
    const rollbackButtons = screen.getAllByRole('button', { name: /Rollback to version/ });
    expect(rollbackButtons.length).toBeGreaterThan(0);
    expect(rollbackButtons.every((button) => (button as HTMLButtonElement).disabled)).toBe(true);
  });
});

function renderPolicyHistoryView({
  token = jwtWithRoles(['admin']),
}: {
  token?: string | null;
} = {}) {
  clearMemoryToken();
  if (token !== null) {
    setMemoryToken(token);
  }

  render(
    <MemoryRouter>
      <PolicyHistoryView />
    </MemoryRouter>,
  );
}

function policyHistoryFetchMock({
  canWrite = true,
  policy,
  pages,
  policyEtags = ['"etag-initial"'],
  rollbackStatus = 200,
  rollbackBody = { error: 'If-Match does not match the current policy ETag' },
  rollbackWarning = false,
  versionPolicies,
  baseline,
}: {
  /** The starting policy the gateway kept, served where the history ends. */
  baseline?: PolicyDocument;
  /** What each version recorded, where a test compares versions. */
  versionPolicies?: Record<number, PolicyDocument>;
  canWrite?: boolean;
  policy: PolicyDocument;
  pages: PolicyHistoryPageFixture[];
  policyEtags?: string[];
  rollbackStatus?: number;
  rollbackBody?: unknown;
  rollbackWarning?: boolean;
}) {
  let policyRequestCount = 0;
  let firstPageRequestCount = 0;
  const historyQueries: string[] = [];
  const rollbackHeaders: Array<string | null> = [];
  const replaced: Array<{ ifMatch: string | null; policy: unknown }> = [];

  const fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');

    if (url.pathname === '/v1/admin/policy' && !init?.method) {
      const etag =
        policyEtags[Math.min(policyRequestCount, policyEtags.length - 1)] ?? null;
      policyRequestCount += 1;
      return Promise.resolve(jsonResponse(200, policy, { ...(etag ? { ETag: etag } : {}), 'x-greengateway-policy-write': String(canWrite) }));
    }

    if (url.pathname === '/v1/admin/policy' && init?.method === 'PUT') {
      replaced.push({
        ifMatch: requestHeader(init.headers, 'If-Match'),
        policy: JSON.parse(String(init.body)),
      });
      return Promise.resolve(jsonResponse(200, policy, { ETag: '"etag-restored"' }));
    }

    if (url.pathname === '/v1/admin/policy/history') {
      if (url.searchParams.get('include_policy') === 'true') {
        const version = Number(url.searchParams.get('cursor')) - 1;
        if (versionPolicies) {
          const recorded = versionPolicies[version];
          return Promise.resolve(
            jsonResponse(200, {
              versions: recorded
                ? [{ ...historyVersion(version, { action: 'policy_replaced' }), policy: recorded }]
                : [],
              next_cursor: null,
              ...(baseline && !recorded
                ? { baseline: { created_at: '2026-07-01T00:00:00Z', policy: baseline } }
                : {}),
            }),
          );
        }
        return Promise.resolve(
          jsonResponse(200, {
            versions: [
              {
                ...historyVersion(version, { action: 'policy_replaced' }),
                policy: {
                  ...policy,
                  roles: { ...policy.roles, auditor: { permissions: ['admin:audit:read'] } },
                },
              },
            ],
            next_cursor: null,
          }),
        );
      }
      historyQueries.push(url.searchParams.toString());
      if (url.searchParams.has('cursor')) {
        return Promise.resolve(jsonResponse(200, pages[1]));
      }

      const page = pages[Math.min(firstPageRequestCount, pages.length - 1)];
      firstPageRequestCount += 1;
      return Promise.resolve(jsonResponse(200, page));
    }

    if (
      url.pathname.startsWith('/v1/admin/policy/rollback/') &&
      init?.method === 'POST'
    ) {
      rollbackHeaders.push(requestHeader(init.headers, 'If-Match'));
      if (rollbackStatus !== 200) {
        return Promise.resolve(jsonResponse(rollbackStatus, rollbackBody));
      }

      return Promise.resolve(
        jsonResponse(200, policy, {
          ETag: '"etag-rollback"',
          ...(rollbackWarning
            ? {
                'X-GreenGateway-Policy-History-Warning':
                  'policy_history_append_failed',
              }
            : {}),
        }),
      );
    }

    return Promise.reject(new Error(`unexpected fetch: ${url.pathname}`));
  });

  return { fetch, historyQueries, rollbackHeaders, replaced };
}

type PolicyHistoryPageFixture = {
  versions: PolicyVersionFixture[];
  next_cursor: string | null;
  baseline?: { created_at: string };
};

type PolicyVersionFixture = {
  version: number;
  actor: string;
  created_at: string;
  diff_summary: Record<string, unknown>;
};

function historyVersion(
  version: number,
  diff_summary: Record<string, unknown>,
): PolicyVersionFixture {
  return {
    version,
    actor: 'user-123',
    created_at: '2026-07-04T12:00:00Z',
    diff_summary,
  };
}

function requestHeader(headers: HeadersInit | undefined, name: string): string | null {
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

function policyDocument(
  overrides: Partial<PolicyDocument> = {},
): PolicyDocument {
  return {
    schema_version: '0.1.0',
    id: 'test-policy',
    default_action: 'deny',
    enforcement_mode: 'enforce',
    roles: {
      admin: { permissions: ['*'] },
    },
    routes: [],
    rules: [],
    ...overrides,
  };
}

function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}

function jwtWithRoles(roles: string[]): string {
  return [
    base64UrlJson({ alg: 'none', typ: 'JWT' }),
    base64UrlJson({ sub: 'test-user', roles }),
    'signature',
  ].join('.');
}

function base64UrlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}
