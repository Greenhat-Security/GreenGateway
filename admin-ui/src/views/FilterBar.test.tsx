import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { countActiveFilters, FilterBar } from './FilterBar';

afterEach(cleanup);

describe('FilterBar', () => {
  it('counts the filters that narrow the list, not the sort order or page size', () => {
    expect(countActiveFilters({ method: '', path: '  ', sort: 'last_seen', limit: 50, stale: false })).toBe(0);
    expect(countActiveFilters({ method: 'GET', path: '/orders', sort: 'last_seen', stale: true })).toBe(3);
  });

  it('says how many filters are on while folded, and unfolds the fields', () => {
    const submitted = vi.fn((event: { preventDefault: () => void }) => event.preventDefault());
    render(
      <FilterBar applied={{ method: 'GET' }} onSubmit={submitted}>
        <button type="submit">Apply filters</button>
      </FilterBar>,
    );
    const toggle = screen.getByRole('button', { name: 'Filters (1 on)' });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(submitted).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
    expect(submitted).toHaveBeenCalledTimes(1);
  });
});
