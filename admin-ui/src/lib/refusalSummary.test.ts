import { describe, expect, it } from 'vitest';

import type { AuditEvent } from './audit';
import { rankRefusals, summarizeRefusals } from './refusalSummary';

function event(event_type: string, payload: AuditEvent['payload'], user?: string): AuditEvent {
  return {
    event_id: `${event_type}-${Math.random()}`,
    event_type,
    timestamp: '2026-12-25T00:00:00Z',
    schema_version: 1,
    request_id: 'r',
    source_ip: '127.0.0.1',
    actor: user ? { user_id: user } as AuditEvent['actor'] : null,
    payload,
  };
}

describe('summarizeRefusals', () => {
  it('groups refusals by why, most frequent first, and leaves allowed requests out', () => {
    const groups = summarizeRefusals([
      event('authz.allowed', { path: '/orders' }, 'alice'),
      event('authz.denied', { reason: 'missing_permission', path: '/admin' }, 'bob'),
      event('authz.denied', { reason: 'missing_permission', path: '/admin' }, 'carol'),
      event('authz.denied', { reason: 'missing_permission', path: '/pay' }, 'bob'),
      event('auth.failure', { failure_reason: 'token_expired' }),
      event('http.request_observed', { status: 429, path: '/orders' }),
      event('http.request_observed', { status: 200, path: '/orders' }, 'alice'),
    ]);
    expect(groups.map((group) => [group.label, group.count])).toEqual([
      ['Refused by policy: no role of the caller holds the permission this route requires', 3],
      ['Credential refused: token_expired', 1],
      ['Rate limited', 1],
    ]);
    expect(groups[0].callers).toEqual(['bob', 'carol']);
    expect(groups[0].topPath).toBe('/admin');
    expect(groups[1].callers).toEqual(['unidentified caller']);
  });

  it('counts a refused request from its own record when the page holds no decision event', () => {
    const observed = (request_id: string, status: number, user?: string) => ({
      ...event(
        'http.request_observed',
        { status, path: '/pay', policy_reason: 'missing_permission', policy_decision: 'denied' },
        user,
      ),
      request_id,
    });
    // A search by status returns only request records.
    const byStatus = summarizeRefusals([observed('a', 403, 'bob'), observed('b', 403, 'carol')]);
    expect(byStatus.map((group) => [group.label, group.count])).toEqual([
      ['Refused by policy: no role of the caller holds the permission this route requires', 2],
    ]);
    // With the decision event on the page too, the request counts once.
    const both = summarizeRefusals([
      observed('a', 403, 'bob'),
      { ...event('authz.denied', { reason: 'missing_permission', path: '/pay' }, 'bob'), request_id: 'a' },
    ]);
    expect(both.map((group) => group.count)).toEqual([1]);
    // An upstream's own 403 or 401, forwarded by the gateway, is no refusal of the gateway's.
    expect(
      summarizeRefusals([
        event('http.request_observed', { status: 403, policy_decision: 'allowed', upstream_status: 403 }, 'bob'),
        event(
          'http.request_observed',
          { status: 401, auth_outcome: 'authenticated', policy_decision: 'allowed', upstream_status: 401 },
          'bob',
        ),
      ]),
    ).toEqual([]);
  });

  it('is empty when nothing was refused', () => {
    expect(summarizeRefusals([event('authz.allowed', {}, 'alice')])).toEqual([]);
  });
});

describe('rankRefusals', () => {
  it('ranks callers, addresses and paths among the refusals only', () => {
    const events = [
      event('authz.denied', { path: '/a', policy_reason: 'missing_permission' }, 'mallory'),
      event('authz.denied', { path: '/a', policy_reason: 'missing_permission' }, 'mallory'),
      event('http.request_observed', { path: '/b', status: 429 }),
      event('http.request_observed', { path: '/c', status: 200 }, 'alice'),
    ];
    const ranking = rankRefusals(events);
    expect(ranking.callers).toEqual([['mallory', 2], ['not signed in', 1]]);
    expect(ranking.addresses).toEqual([['127.0.0.1', 3]]);
    expect(ranking.paths).toEqual([['/a', 2], ['/b', 1]]);
  });
});
