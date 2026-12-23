import { describe, expect, it } from 'vitest';

import { displaySignalTarget, type DiscoverySignal } from './signals';

function signal(kind: string, identity: DiscoverySignal['target']['identity']): DiscoverySignal {
  return {
    id: 'signal-1',
    signal_type: 'principal_new_to_endpoint',
    target: { kind, identity },
    explanation: '',
    evidence: {},
    state: 'open',
    created_at: '2026-12-01T10:00:00Z',
    updated_at: '2026-12-01T10:00:00Z',
    transitioned_at: null,
    transitioned_by: null,
  };
}

describe('displaySignalTarget', () => {
  it('names the endpoint and the principal that used it', () => {
    expect(
      displaySignalTarget(
        signal('principal_endpoint', {
          method: 'GET',
          endpoint_template: '/orders/{id}',
          principal: 'reader-1',
          issuer: 'https://idp-a.example',
        }),
      ),
    ).toBe('GET /orders/{id} by reader-1');
  });

  it('shows the whole identity of a target it cannot name', () => {
    expect(displaySignalTarget(signal('principal_endpoint', { method: 'GET' }))).toBe(
      'principal_endpoint {"method":"GET"}',
    );
  });
});
