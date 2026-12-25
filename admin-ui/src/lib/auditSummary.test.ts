import { describe, expect, it } from 'vitest';

import type { AuditEvent } from './audit';
import { summarizeAuditEvent } from './auditSummary';

function event(event_type: string, payload: AuditEvent['payload'], user?: string): AuditEvent {
  return {
    event_id: 'e1',
    event_type,
    timestamp: '2026-12-25T00:00:00Z',
    schema_version: 1,
    request_id: 'r1',
    source_ip: '127.0.0.1',
    actor: user ? { user_id: user } as AuditEvent['actor'] : null,
    payload,
  };
}

describe('summarizeAuditEvent', () => {
  it('says who was refused what, and why, in words', () => {
    expect(
      summarizeAuditEvent(
        event(
          'authz.denied',
          { method: 'GET', path: '/v1/admin/status', permission: 'admin:status:read', reason: 'missing_permission' },
          'reader-dev-user',
        ),
      ),
    ).toBe(
      'reader-dev-user was refused GET /v1/admin/status: no role of the caller holds the permission this route requires (admin:status:read).',
    );
  });

  it('names a rate-limited request as one, although the record carries no reason', () => {
    expect(
      summarizeAuditEvent(event('http.request_observed', { method: 'GET', path: '/health', status: 429 })),
    ).toBe('GET /health from an unidentified caller was rate limited before sign-in was checked.');
  });

  it('keeps a reason code it has no words for', () => {
    expect(
      summarizeAuditEvent(event('auth.failure', { path: '/mcp', reason: 'token_expired' })),
    ).toBe('A credential was refused for /mcp: token_expired.');
  });

  it('has nothing to say about an event type it does not know', () => {
    expect(summarizeAuditEvent(event('cluster.contract_fenced', {}))).toBeNull();
  });
});
