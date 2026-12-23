import { describe, expect, it } from 'vitest';

import { DASHBOARD, NAV_GROUPS, pageForPath } from './navigation';

describe('navigation', () => {
  it('names every listed view by its own path', () => {
    expect(pageForPath(DASHBOARD.to)).toEqual({ title: 'Dashboard', group: null });
    for (const group of NAV_GROUPS) {
      for (const item of group.items) {
        expect(pageForPath(item.to)).toEqual({ title: item.title, group: group.label });
      }
    }
  });

  it('lists each view once', () => {
    const paths = NAV_GROUPS.flatMap((group) => group.items.map((item) => item.to));
    expect(new Set(paths).size).toBe(paths.length);
  });

  it('places detail pages in the group of their list', () => {
    expect(pageForPath('/traffic/detail').group).toBe('Observe');
    expect(pageForPath('/connections/some-id').group).toBe('Upstreams');
    expect(pageForPath('/connections/some-id/edit').group).toBe('Upstreams');
    expect(pageForPath('/tools/some-id/playground').group).toBe('Upstreams');
    expect(pageForPath('/identities/detail').group).toBe('Access');
  });

  it('has a title for a path that no view serves', () => {
    expect(pageForPath('/no-such-view')).toEqual({ title: 'Not found', group: null });
  });
});
