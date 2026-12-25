// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { LogIntegrity } from './LogIntegrity';

function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('LogIntegrity', () => {
  it('says how many events match the chain', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(200, { enabled: true, verified: true, events_checked: 1200, events_before_chain: 0 }),
      ),
    );
    render(<LogIntegrity />);
    fireEvent.click(screen.getByRole('button', { name: 'Check the log for tampering' }));
    expect(await screen.findByText(/No sign of tampering: 1,200 events match the chain/)).toBeTruthy();
  });

  it('does not call a log clean when nothing was checked', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(200, { enabled: true, verified: true, events_checked: 0, events_before_chain: 812 }),
      ),
    );
    render(<LogIntegrity />);
    fireEvent.click(screen.getByRole('button', { name: 'Check the log for tampering' }));
    expect(
      await screen.findByText(/Nothing could be checked: the chain covers no events, and 812 events are outside it/),
    ).toBeTruthy();
    expect(screen.queryByText(/No sign of tampering/)).toBeNull();
  });

  it('names the first entry that does not match', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(200, {
          enabled: true,
          verified: false,
          events_checked: 4,
          first_failure: { kind: 'event_altered', sequence: 5, event_id: 'evt-5' },
        }),
      ),
    );
    render(<LogIntegrity />);
    fireEvent.click(screen.getByRole('button', { name: 'Check the log for tampering' }));
    expect(
      await screen.findByText(/an event was changed after it was written, at entry 5 \(event evt-5\)/),
    ).toBeTruthy();
  });

  it('says how to turn it on when it is off', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(200, { enabled: false })));
    render(<LogIntegrity />);
    fireEvent.click(screen.getByRole('button', { name: 'Check the log for tampering' }));
    expect(await screen.findByText(/Tamper evidence is off/)).toBeTruthy();
  });
});
