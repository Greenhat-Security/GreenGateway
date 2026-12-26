import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { projectUnmappedParameters } from '../lib/unmappedParameters';
import { UnmappedParameters } from './UnmappedParameters';

const tenant = {
  method: 'post',
  path_template: '/customers/{customer_id}/notes',
  tool_name: 'addNote',
  name: 'X-Tenant',
  location: 'header',
  required: true,
};

describe('UnmappedParameters', () => {
  it('shows nothing when every parameter is sent', () => {
    const { container } = render(<UnmappedParameters parameters={[]} headingId="unmapped" />);
    expect(container.textContent).toBe('');
  });

  it('names each parameter a tool leaves out and says when the API requires one', () => {
    render(
      <UnmappedParameters
        parameters={[tenant, { ...tenant, name: 'session', location: 'cookie', required: false }]}
        headingId="unmapped"
      />,
    );
    const notice = screen.getByRole('status');
    expect(notice.textContent).toContain('2 parameters in the document get no tool argument');
    expect(notice.textContent).toContain('marks one of these as required');
    expect(notice.textContent).toContain('addNote (POST /customers/{customer_id}/notes): header parameter X-Tenant, required');
    expect(notice.textContent).toContain('cookie parameter session, optional');
  });

  it('says a Connection may send the header itself', () => {
    const { container } = render(
      <UnmappedParameters parameters={[tenant]} headingId="unmapped-connection" viaConnection />,
    );
    expect(container.textContent).toContain('only when this Connection sends it');
    expect(container.textContent).not.toContain('These tools leave it out');
  });

  it('reads the list from a preview and tolerates a gateway that sends none', () => {
    expect(projectUnmappedParameters(undefined)).toEqual([]);
    expect(projectUnmappedParameters([tenant, { name: 'broken' }, null])).toEqual([tenant]);
  });
});
