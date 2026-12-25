import { describe, expect, it } from 'vitest';

import { auditIntegrityFailureText, projectAuditIntegrity } from './auditIntegrity';

describe('audit integrity answer', () => {
  it('reads off, verified and failed answers', () => {
    expect(projectAuditIntegrity({ enabled: false })).toEqual({ kind: 'off' });
    expect(
      projectAuditIntegrity({
        enabled: true,
        verified: true,
        events_checked: 12,
        events_before_chain: 3,
        pruned_through: null,
      }),
    ).toEqual({ kind: 'verified', eventsChecked: 12, eventsBeforeChain: 3, prunedThrough: null });
    expect(
      projectAuditIntegrity({
        enabled: true,
        verified: false,
        events_checked: 4,
        first_failure: { kind: 'event_altered', sequence: 5, event_id: 'evt-5' },
      }),
    ).toEqual({ kind: 'failed', failure: 'event_altered', sequence: 5, eventId: 'evt-5' });
  });

  it('refuses an answer that says neither on nor off, and words every failure', () => {
    expect(projectAuditIntegrity({})).toBeNull();
    expect(projectAuditIntegrity('yes')).toBeNull();
    expect(auditIntegrityFailureText('event_altered')).toContain('changed');
    expect(auditIntegrityFailureText('something_new')).toContain('could not be confirmed');
  });
});
