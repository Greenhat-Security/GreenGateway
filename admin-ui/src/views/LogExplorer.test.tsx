import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, useLocation } from 'react-router-dom';

import { AuditEvent } from '../lib/audit';
import { LogExplorer } from './LogExplorer';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('LogExplorer', () => {
  it('loads the next cursor page and appends results', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(200, {
          events: [auditEvent({ event_id: 'first', event_type: 'audit.first' })],
          next_cursor: 7,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(200, {
          events: [
            auditEvent({ event_id: 'second', event_type: 'audit.second' }),
          ],
          next_cursor: null,
        }),
      );
    vi.stubGlobal('fetch', fetchMock);

    renderLogExplorer();

    expect(await screen.findByText('audit.first')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));

    expect(await screen.findByText('audit.second')).toBeTruthy();
    expect(screen.getByText('audit.first')).toBeTruthy();

    const secondUrl = new URL(
      String(fetchMock.mock.calls[1][0]),
      'http://localhost',
    );
    expect(secondUrl.pathname).toBe('/v1/admin/audit');
    expect(secondUrl.searchParams.get('before_id')).toBe('7');
  });

  it.each([
    {
      status: 401,
      body: { error: 'unauthorized' },
      text: 'Bearer token required',
    },
    {
      status: 403,
      body: { error: 'forbidden' },
      text: 'Admin role required',
    },
    {
      status: 503,
      body: { error: 'audit query store not configured' },
      text: 'Audit store unavailable',
    },
  ])('renders a meaningful $status error state', async ({ status, body, text }) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(status, body)));

    renderLogExplorer();

    expect(await screen.findByText(text)).toBeTruthy();
  });

  it('asks for the events of one client address', async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(jsonResponse(200, { events: [], next_cursor: null })));
    vi.stubGlobal('fetch', fetchMock);

    renderLogExplorer('/logs?source_ip=203.0.113.7');

    expect(await screen.findByDisplayValue('203.0.113.7')).toBeTruthy();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const sent = new URL(String(fetchMock.mock.calls[0][0]), 'http://localhost').searchParams;
    expect(sent.get('source_ip')).toBe('203.0.113.7');
  });

  it('opens on the request a link names, and forgets it when cleared', async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(jsonResponse(200, { events: [auditEvent({ request_id: 'gw/2+', payload: { path: '/orders' } })], next_cursor: null })));
    vi.stubGlobal('fetch', fetchMock);
    const query = (call: number) => new URL(String(fetchMock.mock.calls[call][0]), 'http://localhost').searchParams;

    renderLogExplorer('/logs?request_id=gw%2F1');
    const row = await screen.findByRole('link', { name: 'gw/2+' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(query(0).get('request_id')).toBe('gw/1');

    // The ID in a row narrows the page to that request.
    fireEvent.click(row);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(query(1).get('request_id')).toBe('gw/2+');
    expect((screen.getByLabelText('Request ID') as HTMLInputElement).value).toBe('gw/2+');

    await screen.findByRole('link', { name: 'gw/2+' });
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
    expect(query(2).has('request_id')).toBe(false);
    fireEvent.click(await screen.findByRole('link', { name: 'gw/2+' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(4));
    expect(query(3).get('request_id')).toBe('gw/2+');
  });

  it('finds a request by the ID its caller sent', async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(jsonResponse(200, { events: [], next_cursor: null })));
    vi.stubGlobal('fetch', fetchMock);

    renderLogExplorer('/logs?client_request_id=run-7');
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const sent = new URL(String(fetchMock.mock.calls[0][0]), 'http://localhost').searchParams;
    expect(sent.get('client_request_id')).toBe('run-7');
    expect(sent.has('request_id')).toBe(false);
    expect((screen.getByLabelText(/request ID$/, { selector: 'input[placeholder^="X-Request-Id"]' }) as HTMLInputElement).value).toBe('run-7');
  });

  it('counts every matching record on request when the page holds only some', async () => {
    const denied = (id: string) =>
      auditEvent({ event_id: id, request_id: id, event_type: 'authz.denied', payload: { path: '/admin', reason: 'missing_permission', method: 'GET' } });
    const fetchMock = vi.fn().mockImplementation((input: unknown) => {
      const sent = new URL(String(input), 'http://localhost').searchParams;
      if (sent.get('limit') === null || sent.get('limit') === '100') {
        // The page: one refusal, and more to come.
        return Promise.resolve(jsonResponse(200, { events: [denied('e1')], next_cursor: 7 }));
      }
      // The full read, in two parts.
      return Promise.resolve(
        sent.has('before_id')
          ? jsonResponse(200, { events: [denied('e3')], next_cursor: null })
          : jsonResponse(200, { events: [denied('e1'), denied('e2')], next_cursor: 9 }),
      );
    });
    vi.stubGlobal('fetch', fetchMock);

    renderLogExplorer('/logs?status=403');

    expect(await screen.findByText('1 refusal in the 1 events loaded')).toBeTruthy();
    expect(screen.getByText(/More records match these filters/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Count every matching record' }));

    expect(await screen.findByText('3 refusals in all 3 matching events')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Count every matching record' })).toBeNull();
    const full = fetchMock.mock.calls
      .map(([input]) => new URL(String(input), 'http://localhost').searchParams)
      .filter((sent) => sent.get('limit') !== null && sent.get('limit') !== '100');
    expect(full).toHaveLength(2);
    expect(full.every((sent) => sent.get('status') === '403')).toBe(true);
  });

  it('sums up the refusals on the page and folds a request into one row on request', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(200, {
      events: [
        auditEvent({ event_id: 'e1', request_id: 'req-9', event_type: 'http.request_observed', payload: { path: '/admin', status: 403, method: 'GET' } }),
        auditEvent({ event_id: 'e2', request_id: 'req-9', event_type: 'authz.denied', payload: { path: '/admin', reason: 'missing_permission', method: 'GET' } }),
        auditEvent({ event_id: 'e3', request_id: 'req-9', event_type: 'auth.success', payload: { path: '/admin' } }),
      ],
      next_cursor: null,
    })));

    renderLogExplorer();

    expect(await screen.findByText('1 refusal in all 3 matching events')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Count every matching record' })).toBeNull();
    expect(screen.getByText(/Refused by policy: no role of the caller holds the permission/)).toBeTruthy();
    expect(screen.getAllByRole('button', { name: /^Expand event/ })).toHaveLength(3);

    fireEvent.click(screen.getByLabelText(/One row per request/));
    expect(screen.getAllByRole('button', { name: /^Expand event/ })).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Expand event e2' })).toBeTruthy();
    expect(screen.getByText('+2 more of this request')).toBeTruthy();
  });

  it('sends the method and reason filters', async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(jsonResponse(200, { events: [], next_cursor: null })));
    vi.stubGlobal('fetch', fetchMock);

    renderLogExplorer();
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    fireEvent.change(screen.getByLabelText('Method'), { target: { value: 'POST' } });
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'missing_permission' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    const sent = new URL(String(fetchMock.mock.calls[1][0]), 'http://localhost').searchParams;
    expect(sent.get('method')).toBe('POST');
    expect(sent.get('reason')).toBe('missing_permission');
  });

  it('opens a shared search from the address, and keeps an applied one there', async () => {
    // Typing a caller also asks who may read token names; only the log queries count here.
    const fetchMock = vi.fn().mockImplementation((url: unknown) =>
      Promise.resolve(String(url).includes('/audit')
        ? jsonResponse(200, { events: [], next_cursor: null })
        : jsonResponse(403, { error: 'forbidden' })));
    const auditCalls = () => fetchMock.mock.calls.filter(([url]) => String(url).includes('/audit'));
    vi.stubGlobal('fetch', fetchMock);
    const query = (call: number) => new URL(String(auditCalls()[call][0]), 'http://localhost').searchParams;

    renderLogExplorer('/logs?event_type=authz.denied&path=%2Forders%2F*');
    await waitFor(() => expect(auditCalls()).toHaveLength(1));
    expect(query(0).get('event_type')).toBe('authz.denied');
    expect(query(0).get('path')).toBe('/orders/*');
    expect((screen.getByLabelText('Path') as HTMLInputElement).value).toBe('/orders/*');

    fireEvent.change(screen.getByLabelText('Principal'), { target: { value: 'alice' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
    await waitFor(() => expect(auditCalls()).toHaveLength(2));
    expect(query(1).get('actor')).toBe('alice');
    const address = new URLSearchParams(screen.getByTestId('address').textContent ?? '');
    expect(address.get('actor')).toBe('alice');
    expect(address.get('event_type')).toBe('authz.denied');

    // A time goes into the address as an absolute instant, and comes back as local time.
    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-12-25T09:00' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
    await waitFor(() => expect(auditCalls()).toHaveLength(3));
    const shared = new URLSearchParams(screen.getByTestId('address').textContent ?? '');
    expect(shared.get('from')).toBe(new Date('2026-12-25T09:00').toISOString());
    expect((screen.getByLabelText('From') as HTMLInputElement).value).toBe('2026-12-25T09:00');
    expect(auditCalls()).toHaveLength(3);
  });

  it('exports every matching event, not only the loaded page', async () => {
    const createObjectURL = vi.fn((_blob: Blob) => 'blob:logs');
    vi.stubGlobal('URL', class extends URL {
      static createObjectURL = createObjectURL;
      static revokeObjectURL = vi.fn();
    });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    const fetchMock = vi.fn()
      .mockImplementation((input: string) => {
        const params = new URL(String(input), 'http://localhost').searchParams;
        const second = params.get('before_id') === '5';
        return Promise.resolve(jsonResponse(200, {
          events: [auditEvent({ event_id: second ? 'older' : 'newer', payload: { path: '/orders' } })],
          next_cursor: second ? null : 5,
        }));
      });
    vi.stubGlobal('fetch', fetchMock);
    renderLogExplorer();
    await screen.findByText('http.request_observed');
    fireEvent.click(screen.getByRole('button', { name: 'Export' }));

    expect(await screen.findByText('Saved 2 events.')).toBeTruthy();
    expect(click).toHaveBeenCalledTimes(1);
    const text = await createObjectURL.mock.calls[0][0].text();
    expect(text.trim().split('\n').map((line) => JSON.parse(line).event_id)).toEqual(['newer', 'older']);
    click.mockRestore();
  });

  it('saves nothing when an export fails part way', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(200, { events: [auditEvent({ payload: { path: '/orders' } })], next_cursor: 5 }))
      .mockResolvedValueOnce(jsonResponse(200, { events: [auditEvent({ payload: { path: '/orders' } })], next_cursor: 5 }))
      .mockResolvedValueOnce(jsonResponse(500, { error: 'audit query failed' }));
    vi.stubGlobal('fetch', fetchMock);
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    renderLogExplorer();
    await screen.findByText('http.request_observed');
    fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    expect(await screen.findByText(/Export failed, and no file was saved/)).toBeTruthy();
    expect(click).not.toHaveBeenCalled();
    click.mockRestore();
  });

  it('expands a row to reveal the complete event JSON', async () => {
    const event = auditEvent({
      event_id: 'event-1',
      actor: {
        user_id: 'alice',
        roles: ['admin', 'operator'],
        auth_mode: 'bearer_token',
      },
      payload: {
        path: '/admin',
        status: 201,
        method: 'POST',
        latency_ms: 12,
      },
      schema_version: 1,
      user_agent: 'curl/8.8.0',
    });
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(200, {
          events: [event],
          next_cursor: null,
        }),
      ),
    );

    renderLogExplorer();

    expect(await screen.findByText('http.request_observed')).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Expand event event-1' }),
    );

    const json = screen.getByTestId('event-json-event-1');
    expect(json.textContent).toContain('"schema_version": 1');
    expect(json.textContent).toContain('"roles": [');
    expect(json.textContent).toContain('"user_agent": "curl/8.8.0"');
    expect(json.textContent).toContain('"latency_ms": 12');
  });
});

function Address() {
  return <span data-testid="address" hidden>{useLocation().search}</span>;
}

function renderLogExplorer(entry = '/logs') {
  render(
    <MemoryRouter initialEntries={[entry]}>
      <LogExplorer />
      <Address />
    </MemoryRouter>,
  );
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
    },
  });
}

function auditEvent(overrides: Partial<AuditEvent> = {}): AuditEvent {
  return {
    event_id: 'event',
    event_type: 'http.request_observed',
    timestamp: '2024-06-01T12:00:00Z',
    schema_version: 1,
    request_id: 'req-1',
    source_ip: '127.0.0.1',
    user_agent: null,
    actor: {
      user_id: 'admin-user',
      roles: ['admin'],
      auth_mode: 'bearer_token',
    },
    payload: {
      path: '/health',
      status: 200,
      method: 'GET',
    },
    ...overrides,
  };
}
