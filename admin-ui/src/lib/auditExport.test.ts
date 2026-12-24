import { afterEach, describe, expect, it, vi } from 'vitest';

import { AuditEvent, emptyAuditFilters } from './audit';
import { MAX_EXPORTED_EVENTS, exportAuditEvents } from './auditExport';

afterEach(() => vi.unstubAllGlobals());

const event = (overrides: Partial<AuditEvent> = {}): AuditEvent => ({
  event_id: 'e', event_type: 'http.request_observed', timestamp: '2026-01-01T00:00:00Z',
  schema_version: '0.2.0', request_id: 'r', source_ip: '203.0.113.1', payload: {}, ...overrides,
});

function stubPages(page: (call: number) => { events: AuditEvent[]; next_cursor: number | null }) {
  const fetchMock = vi.fn((_input: string, _init?: RequestInit) => Promise.resolve(new Response(
    JSON.stringify(page(fetchMock.mock.calls.length)), { headers: { 'Content-Type': 'application/json' } })));
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

const options = () => ({ signal: new AbortController().signal, onProgress: vi.fn() });

describe('exportAuditEvents', () => {
  it('reads full pages with the same filters', async () => {
    const fetchMock = stubPages((call) => ({ events: [event()], next_cursor: call < 3 ? 100 - call : null }));
    const result = await exportAuditEvents({ ...emptyAuditFilters(), requestId: 'r' }, 'jsonl', options());
    expect(result).toMatchObject({ count: 3, truncated: false });
    const urls = fetchMock.mock.calls.map(([url]) => new URL(url, 'http://localhost').searchParams);
    expect(urls.map((params) => [params.get('before_id'), params.get('limit'), params.get('request_id')]))
      .toEqual([[null, '500', 'r'], ['99', '500', 'r'], ['98', '500', 'r']]);
  });

  it('stops at the limit and says more events matched', async () => {
    const page = Array.from({ length: 500 }, () => event());
    const fetchMock = stubPages(() => ({ events: page, next_cursor: 7 }));
    const result = await exportAuditEvents(emptyAuditFilters(), 'jsonl', options());
    expect(result).toMatchObject({ count: MAX_EXPORTED_EVENTS, truncated: true });
    expect(fetchMock).toHaveBeenCalledTimes(MAX_EXPORTED_EVENTS / 500);
  });

  it('writes CSV a spreadsheet neither misreads nor runs', async () => {
    stubPages(() => ({
      events: [event({
        user_agent: '=HYPERLINK("http://evil.example")',
        actor: { user_id: ' @sum', roles: ['a', 'b'], auth_mode: 'bearer_token', issuer: 'https://idp.example/' },
        payload: { path: '/a,b', status: -1, method: 'GET', note: 'line\nbreak' },
      })],
      next_cursor: null,
    }));
    const { text } = await exportAuditEvents(emptyAuditFilters(), 'csv', options());
    expect(text).toBe([
      'timestamp,event_type,request_id,source_ip,principal,issuer,auth_mode,roles,method,path,status,reason,user_agent,event_id,payload',
      `2026-01-01T00:00:00Z,http.request_observed,r,203.0.113.1,' @sum,https://idp.example/,bearer_token,a b,GET,"/a,b",-1,,"'=HYPERLINK(""http://evil.example"")",e,"{""path"":""/a,b"",""status"":-1,""method"":""GET"",""note"":""line\\nbreak""}"`,
      '',
    ].join('\r\n'));
  });
});
