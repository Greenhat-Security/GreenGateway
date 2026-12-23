import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';

import { EventTime } from './EventTime';

afterEach(cleanup);

describe('EventTime', () => {
  it('shows a readable UTC time and keeps the recorded value', () => {
    const recorded = '2026-07-04T09:00:01.123456789Z';
    render(<EventTime value={recorded} />);
    const time = screen.getByText('2026-07-04 09:00:01 UTC');
    expect(time.getAttribute('datetime')).toBe(recorded);
    expect(time.getAttribute('title')).toBe(recorded);
  });

  it('converts an offset to UTC', () => {
    render(<EventTime value="2026-07-04T09:00:00+02:00" />);
    expect(screen.getByText('2026-07-04 07:00:00 UTC')).toBeTruthy();
  });

  it('shows milliseconds when precise', () => {
    render(<EventTime precise value="2026-07-04T09:00:01.123456789Z" />);
    expect(screen.getByText('2026-07-04 09:00:01.123')).toBeTruthy();
  });

  it('shows a value it cannot parse as it is', () => {
    render(<EventTime value="soon" />);
    expect(screen.getByText('soon')).toBeTruthy();
  });
});
