import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { useRef, useState } from 'react';
import { afterEach, describe, expect, it } from 'vitest';

import { useKeepFocus } from './keepFocus';

function Page() {
  const root = useRef<HTMLDivElement>(null);
  useKeepFocus(root);
  const [confirming, setConfirming] = useState(false);
  const [table, setTable] = useState(0);
  return (
    <div ref={root}>
      <div>
        {confirming ? (
          <button type="button" key="confirm">Confirm</button>
        ) : (
          <button type="button" key="delete" onClick={() => setConfirming(true)}>Delete</button>
        )}
      </div>
      <div key={table}>
        <button type="button">First</button>
        <button type="button" aria-label="Move rule a down" onClick={() => setTable(table + 1)}>
          ↓
        </button>
      </div>
    </div>
  );
}

afterEach(cleanup);

describe('useKeepFocus', () => {
  it('moves focus to what replaced the control', async () => {
    render(<Page />);
    screen.getByText('Delete').focus();
    fireEvent.click(screen.getByText('Delete'));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByText('Confirm')));
  });

  it('finds the same control in a redrawn table', async () => {
    render(<Page />);
    const before = screen.getByLabelText('Move rule a down');
    before.focus();
    fireEvent.click(before);
    await waitFor(() =>
      expect(document.activeElement).toBe(screen.getByLabelText('Move rule a down')),
    );
    expect(document.activeElement).not.toBe(before);
  });

  it('leaves focus alone after a press elsewhere', async () => {
    render(<Page />);
    const button = screen.getByText('Delete');
    button.focus();
    fireEvent.pointerDown(document.body);
    fireEvent.click(button);
    await screen.findByText('Confirm');
    await Promise.resolve();
    expect(document.activeElement).toBe(document.body);
  });
});
