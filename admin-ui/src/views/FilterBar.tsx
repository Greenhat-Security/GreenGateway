import { useId, useState, type FormEvent, type ReactNode } from 'react';

import { Icon } from '../navigation';

/**
 * The filters above a list. On a phone they fold behind a button, so the list
 * itself is what a small screen shows first; the style sheet hides the button
 * and always shows the fields where there is room for both.
 */
export function FilterBar({
  className = '',
  applied,
  onSubmit,
  children,
}: {
  className?: string;
  /** The filters in effect, counted so that a folded bar still says so. */
  applied: object;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const bodyId = useId();
  const activeCount = countActiveFilters(applied);

  return (
    <form
      className={`filter-form filter-bar ${open ? 'is-open' : ''} ${className}`}
      onSubmit={onSubmit}
    >
      <button
        type="button"
        className="secondary-button filter-bar-toggle"
        aria-expanded={open}
        aria-controls={bodyId}
        onClick={() => setOpen(!open)}
      >
        <Icon name="filter" />
        {activeCount > 0 ? `Filters (${activeCount} on)` : 'Filters'}
      </button>
      <div className="filter-bar-body" id={bodyId}>
        {children}
      </div>
    </form>
  );
}

const NOT_FILTERS = ['sort', 'limit'];

/** How many filters narrow the list. Sorting orders it and the limit pages it. */
export function countActiveFilters(applied: object): number {
  return Object.entries(applied).filter(
    ([name, value]) =>
      !NOT_FILTERS.includes(name) &&
      (typeof value === 'string' ? value.trim() !== '' : Boolean(value)),
  ).length;
}
