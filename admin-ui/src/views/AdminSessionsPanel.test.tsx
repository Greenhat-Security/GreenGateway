import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { clearMemoryToken, setMemoryToken } from '../lib/auth';
import type { SignedInPerson } from '../lib/signedInPeople';
import { AdminSessionsPanel } from './AdminSessionsPanel';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  clearMemoryToken();
});

const ALICE: SignedInPerson = {
  subject: 'alice',
  issuer: 'https://idp.example',
  sessions: 2,
  signed_in_at: '2026-01-01T08:00:00.123456Z',
  last_active_at: '2026-01-01T09:30:00Z',
  expires_at: '2026-01-01T16:00:00Z',
  current: false,
};
const BOB: SignedInPerson = { ...ALICE, subject: 'bob', issuer: null, sessions: 1, current: true };

describe('AdminSessionsPanel', () => {
  it('ends one person’s sessions only after a confirmation', async () => {
    const server = serve([ALICE, BOB]);
    render(<AdminSessionsPanel canEnd />);

    expect(await screen.findByText('2 people')).toBeTruthy();
    expect(screen.getAllByText('2026-01-01 08:00:00 UTC')).toHaveLength(2);
    expect(screen.getByText('You').closest('tr')?.textContent).toContain('bob');

    fireEvent.click(screen.getByRole('button', { name: 'End the sessions of bob' }));
    expect(screen.getByText('This signs you out too.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(server.ended).toEqual([]);

    fireEvent.click(screen.getByRole('button', { name: 'End the sessions of alice' }));
    expect(screen.queryByText('This signs you out too.')).toBeNull();
    fireEvent.click(
      screen.getByRole('button', { name: 'Confirm ending the sessions of alice' }),
    );
    expect(await screen.findByText('Ended 2 sessions of alice.')).toBeTruthy();
    expect(await screen.findByText('1 person')).toBeTruthy();
    expect(server.ended).toEqual([{ subject: 'alice', issuer: 'https://idp.example' }]);
  });

  it('says when a change failed and shows what is left', async () => {
    const server = serve([BOB]);
    server.endStatus = 503;
    render(<AdminSessionsPanel canEnd />);
    fireEvent.click(await screen.findByRole('button', { name: 'End the sessions of bob' }));
    fireEvent.click(
      screen.getByRole('button', { name: 'Confirm ending the sessions of bob' }),
    );
    expect((await screen.findByRole('alert')).textContent).toContain('The sessions of bob');
    expect(server.ended).toEqual([{ subject: 'bob', issuer: null }]);
    expect(screen.getByText('1 person')).toBeTruthy();
  });

  it('offers no change without the write permission', async () => {
    serve([ALICE]);
    render(<AdminSessionsPanel canEnd={false} />);
    const button = await screen.findByRole('button', { name: 'End the sessions of alice' });
    expect(button).toHaveProperty('disabled', true);
  });

  it('shows nothing where the gateway issues no sessions', async () => {
    const server = serve([]);
    server.listStatus = 404;
    const { container } = render(<AdminSessionsPanel canEnd />);
    await waitFor(() => expect(container.childElementCount).toBe(0));
  });
});

function serve(initial: SignedInPerson[]) {
  setMemoryToken('generated-opaque-test-token');
  const server = {
    listStatus: 200,
    endStatus: 200,
    ended: [] as unknown[],
  };
  let people = initial;
  const answer = (status: number, body: unknown) =>
    Promise.resolve(
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      }),
    );
  vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const { pathname } = new URL(String(input), 'http://localhost');
    if (pathname === '/v1/admin/principals/sessions') {
      return answer(server.listStatus, { people, truncated: false, error: 'not configured' });
    }
    if (pathname === '/v1/admin/principals/sessions/end' && init?.method === 'POST') {
      const target = JSON.parse(String(init.body)) as { subject: string };
      server.ended.push(target);
      if (server.endStatus !== 200) return answer(server.endStatus, { error: 'unavailable' });
      const gone = people.filter((person) => person.subject === target.subject);
      people = people.filter((person) => person.subject !== target.subject);
      return answer(200, { ended: gone[0].sessions });
    }
    return Promise.reject(new Error(`unexpected fetch: ${pathname}`));
  }));
  return server;
}
