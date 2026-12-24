import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { adminFetchJson } from '../lib/api';
import { clearMemoryToken, setMemoryToken } from '../lib/auth';
import { setFiledApproval } from '../lib/filedApproval';
import { FiledApprovalNotice } from './FiledApprovalNotice';
import { PolicyApprovalsView } from './PolicyApprovalsView';

const ID = `pa_${'a'.repeat(32)}`;
const live = {
  schema_version: '0.1.0',
  default_action: 'deny',
  rules: [{ id: 'orders', path: '/orders', methods: ['GET'], action: 'deny' }],
};
const candidate = { ...live, rules: [{ ...live.rules[0], action: 'allow' }] };

type Overrides = Record<string, unknown>;

function approval(overrides: Overrides = {}) {
  return {
    approval_id: ID,
    state: 'pending',
    action: 'policy_rolled_back',
    requested_by: { issuer: 'https://idp.example', subject: 'ada' },
    decided_by: null,
    base_etag: '"live"',
    candidate_etag: '"candidate"',
    created_at: '2026-12-24T10:00:00Z',
    decided_at: null,
    published_at: null,
    expires_at: '2026-12-27T10:00:00Z',
    stale: false,
    requested_by_caller: false,
    caller_may_decide: true,
    ...overrides,
  };
}

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });

function serve({
  overrides = {},
  permissions = ['admin:policy:read', 'admin:policy:write', 'admin:policy:approve'],
  liveEtag = '"live"',
  required = true,
  after = {},
}: {
  overrides?: Overrides;
  permissions?: string[];
  liveEtag?: string;
  required?: boolean;
  after?: Overrides;
} = {}) {
  const posts: Array<[string, unknown]> = [];
  let current = approval(overrides);
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), 'http://localhost').pathname;
      if (init?.method === 'POST') {
        posts.push([path, JSON.parse(String(init.body))]);
        current = { ...current, ...after };
        return json(current);
      }
      if (path === '/v1/admin/capabilities') return json({ permissions });
      if (path === '/v1/admin/policy') return json(live, 200, { ETag: liveEtag });
      if (path === '/v1/admin/policy/approvals') return json({ required, approvals: [current] });
      if (path === `/v1/admin/policy/approvals/${ID}`) return json({ ...current, policy: candidate });
      throw new Error(`unexpected fetch: ${path}`);
    }),
  );
  return posts;
}

function show(path = `/policy/approvals?request=${ID}`) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <FiledApprovalNotice />
      <PolicyApprovalsView />
    </MemoryRouter>,
  );
}

beforeEach(() => setMemoryToken('test-token'));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  clearMemoryToken();
  setFiledApproval(null);
});

describe('PolicyApprovalsView', () => {
  it('shows what a request changes and approves it', async () => {
    const posts = serve({ after: { state: 'approved' } });
    show('/policy/approvals');

    fireEvent.click(await screen.findByRole('button', { name: /^Review the change ada/ }));
    expect(await screen.findByText('Deny GET on /orders, for anyone')).toBeTruthy();
    expect(screen.getByText('Allow GET on /orders, for anyone')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Withdraw request' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));

    expect(await screen.findByText(/^Approved\. The change is not live/)).toBeTruthy();
    expect(posts).toEqual([
      [`/v1/admin/policy/approvals/${ID}/decision`, { decision: 'approve' }],
    ]);
  });

  it('lets the person who asked only withdraw', async () => {
    serve({ overrides: { requested_by_caller: true, caller_may_decide: false } });
    show();

    expect(await screen.findByText(/another person has to approve it/)).toBeTruthy();
    expect(await screen.findByRole('button', { name: 'Withdraw request' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Reject' })).toBeNull();
  });

  it('publishes an approved request', async () => {
    const posts = serve({ overrides: { state: 'approved' }, after: { state: 'published' } });
    show();

    fireEvent.click(await screen.findByRole('button', { name: 'Publish' }));
    expect(await screen.findByText('Published. The change is live.')).toBeTruthy();
    expect(posts).toEqual([[`/v1/admin/policy/approvals/${ID}/publish`, {}]]);
  });

  it('offers no approval once the live policy moved, whichever answer says so', async () => {
    serve({ liveEtag: '"newer"' });
    show();

    expect(await screen.findByText(/live policy has changed since this was requested/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull();
    expect(screen.queryByRole('group', { name: 'What changes' })).toBeNull();
  });

  it('says when this deployment asks for no approval', async () => {
    serve({ required: false });
    show('/policy/approvals');
    expect(await screen.findByText(/Approval is turned off/)).toBeTruthy();
  });
});

describe('FiledApprovalNotice', () => {
  it('tells where a refused change went, until the identity changes', async () => {
    serve();
    show('/policy/approvals');
    await screen.findByText('Waiting for approval');
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        json(
          {
            error: 'needs approval',
            reason: 'policy_approval_required',
            approval: { approval_id: ID, state: 'pending' },
          },
          409,
        ),
      ),
    );
    await expect(adminFetchJson('/v1/admin/policy', { method: 'PUT', body: '{}' })).rejects.toThrow();

    const link = await screen.findByRole('link', { name: 'View request' });
    expect(link.getAttribute('href')).toBe(`/policy/approvals?request=${ID}`);
    clearMemoryToken();
    await waitFor(() => expect(screen.queryByText('Sent for approval')).toBeNull());
  });
});
