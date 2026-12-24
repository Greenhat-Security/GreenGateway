import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { useUnsavedChanges } from './unsavedChanges';

function Form() {
  const { markChanged, markSaved } = useUnsavedChanges();
  return <>
    <form onChange={markChanged}><label>Name<input /></label></form>
    <button type="button" onClick={markSaved}>Saved</button>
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
});
