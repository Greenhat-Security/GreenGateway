import { describe, expect, it } from 'vitest';

import type { AuditEvent } from '../lib/audit';
import { fileEditSentence } from './PolicyFileEdits';

function event(event_type: string, payload: AuditEvent['payload']): AuditEvent {
  return {
    event_id: '1', event_type, timestamp: '2026-12-25T00:00:00Z', schema_version: 1,
    request_id: 'policy-file-reload', source_ip: 'internal', actor: null, payload,
  };
}

describe('fileEditSentence', () => {
  it('says what a file edit changed in counts', () => {
    expect(
      fileEditSentence(event('policy.file_reloaded', {
        roles: 3, previous_roles: 3, routes: 51, previous_routes: 50, rules: 0,
        default_action: 'allow', previous_default_action: 'deny',
      })),
    ).toBe('The policy in force was replaced from the file: 3 roles, routes 50 to 51, 0 rules, default deny to allow.');
  });

  it('says a failed reload left the policy alone, with the reason', () => {
    expect(
      fileEditSentence(event('policy.file_reload_failed', { reason: 'expected value at line 3' })),
    ).toContain('did not change: expected value at line 3');
  });
});
