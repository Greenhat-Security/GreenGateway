import { describe, expect, it } from 'vitest';

import { describePolicyChanges, policyChangeSentence } from './policyChangeDetail';

describe('policy change detail', () => {
  it('puts the serious access changes first and counts what moved', () => {
    const described = describePolicyChanges({
      roles: { added: 0, removed: 0, changed: 1, permissions_added: 1, permissions_removed: 0 },
      rules: { added: 2, removed: 0, changed: 0, added_ids: ['a', 'b'], removed_ids: [], changed_rules: [] },
      sections_without_detail: ['rate_limits'],
      access_changes: [
        { code: 'allow_or_shadow_rule_added_or_widened', count: 2 },
        { code: 'role_gained_permissions', count: 1 },
        { code: 'role_granted_every_permission', count: 1 },
      ],
    });
    expect(described).toEqual({
      counts: 'roles: 1 changed, 1 permission added; rules: 2 added; also changed: rate limits',
      access: [
        '1 role was granted every permission (*)',
        '2 allow or shadow rules added or changed',
        '1 role gained permissions',
      ],
      serious: true,
    });
  });

  it('says so when a change only tightens', () => {
    expect(policyChangeSentence({
      roles: { added: 0, removed: 0, changed: 1, permissions_added: 0, permissions_removed: 2 },
      access_changes: [],
    })).toBe(' Changed: roles: 1 changed, 2 permissions removed. Nothing in it lets more through.');
  });

  it('shows a code it does not know, and nothing for an event without detail', () => {
    expect(describePolicyChanges({ access_changes: [{ code: 'something_new', count: 1 }] })?.access)
      .toEqual(['something new']);
    expect(describePolicyChanges(undefined)).toBeNull();
    expect(policyChangeSentence(undefined)).toBe('');
    expect(policyChangeSentence({})).toBe('');
  });
});
