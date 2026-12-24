import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { useRef } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { useUnsavedChanges } from './unsavedChanges';

function Form() {
  const { markChanged, markSaved, revision } = useUnsavedChanges();
  const sent = useRef(0);
  return <>
    <form onChange={markChanged}><label>Name<input /></label></form>
    <button type="button" onClick={() => markSaved()}>Saved</button>
    <button type="button" onClick={() => { sent.current = revision(); }}>Send</button>
    <button type="button" onClick={() => markSaved(sent.current)}>Sent saved</button>
    <a href="/elsewhere" onClick={(event) => event.preventDefault()}>Elsewhere</a>
  </>;
}

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe('useUnsavedChanges', () => {
  it('asks only while something typed is unsaved', () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    render(<Form />);
    fireEvent.click(screen.getByText('Elsewhere'));
    expect(confirm).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'half' } });
    fireEvent.click(screen.getByText('Elsewhere'));
    expect(confirm).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByText('Saved'));
    fireEvent.click(screen.getByText('Elsewhere'));
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it('keeps edits made while a save was on its way', () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    render(<Form />);
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'sent' } });
    fireEvent.click(screen.getByText('Send'));
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'typed later' } });
    fireEvent.click(screen.getByText('Sent saved'));
    fireEvent.click(screen.getByText('Elsewhere'));
    expect(confirm).toHaveBeenCalledTimes(1);
  });
});
