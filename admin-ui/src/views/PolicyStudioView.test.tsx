import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { StrictMode } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { AdminShell } from '../App';
import { clearMemoryToken } from '../lib/auth';
import { heldPolicyEdits, releaseHeldPolicyEdits } from './policy-studio/heldEdits';
import { PolicyStudioView } from './PolicyStudioView';

const DRAFT_ID = `pd_${'a'.repeat(32)}`;
const LIVE_ETAG = '"sha256:live-1"';
const READ = 'admin:policy:read';
const WRITE = 'admin:policy:write';
const WAIT = { timeout: 4000 };
const SNAPSHOT_DIGEST = `sha256:${'0'.repeat(64)}`;

// These tests cover every view and section, which the simple view hides.
beforeEach(() => {
  window.localStorage.setItem('greengateway_policy_studio_show_all', '1');
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  clearMemoryToken();
  releaseHeldPolicyEdits();
  vi.useRealTimers();
});

describe('PolicyStudioView', () => {
  it('opens in a simple view, and shows every view and section on request', async () => {
    window.localStorage.removeItem('greengateway_policy_studio_show_all');
    renderStudio(fakeGateway());
    await openDraft();

    const tabs = () => screen.getAllByRole('tab').map((tab) => tab.textContent?.trim());
    expect(tabs()).toEqual(expect.arrayContaining(['Edit', 'Simulate', 'Roles', 'Routes', 'Tools']));
    for (const hidden of ['Evidence', 'Optimize', 'Egress', 'Source', 'Identity mappings']) {
      expect(screen.queryByRole('tab', { name: hidden })).toBeNull();
    }
    expect(screen.queryByText('Revision fingerprints')).toBeNull();
    expect(screen.getByText(/You are editing a private draft of the live policy/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Show all tools' }));
    for (const shown of ['Evidence', 'Optimize', 'Egress', 'Source', 'Identity mappings']) {
      expect(screen.getByRole('tab', { name: shown })).toBeTruthy();
    }
    expect(screen.getByText('Revision fingerprints')).toBeTruthy();
    expect(window.localStorage.getItem('greengateway_policy_studio_show_all')).toBe('1');
    expect(screen.getByRole('button', { name: 'Simple view' }).getAttribute('aria-pressed')).toBe('true');
  });

  it('takes an issuer-bound role mapping through diagnostics, draft save and publication review', async () => {
    const gateway = fakeGateway();
    gateway.validate = source => {
      const { identity_mappings: mappings } = JSON.parse(source);
      return mappings?.[0]?.issuer === ''
        ? jsonResponse(400, { valid: false, schema_version: '1.0.0', diagnostics: [diagnostic({
            code: 'issuer_empty', pointer: '/identity_mappings/0/issuer',
            message: 'An issuer is required.', element_id: 'mapping-1',
          })] })
        : jsonResponse(200, validInspection());
    };
    renderStudio(gateway);
    await openDraft();
    fireEvent.click(screen.getByRole('tab', { name: 'Identity mappings' }));
    fireEvent.click(screen.getByRole('button', { name: 'Use identity mappings' }));
    fireEvent.click(screen.getByRole('button', { name: 'Add mapping' }));
    await screen.findByRole('tab', { name: 'Identity mappings, 1 problem' }, WAIT);
    fireEvent.click(screen.getByRole('tab', { name: 'Overview' }));
    fireEvent.click(screen.getByRole('button', { name: 'Show in editor: /identity_mappings/0/issuer' }));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText('Issuer')), WAIT);

    fireEvent.change(screen.getByLabelText('Issuer'), { target: { value: 'https://idp.example' } });
    fireEvent.change(screen.getByLabelText('Granted roles'), { target: { value: 'support' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add to Granted roles' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
    await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
    const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);
    fireEvent.click(publish);
    const review = screen.getByRole('group', { name: 'Publish this draft?' });
    expect(within(review).getByText(/every role grant must come from a matching identity mapping/)).toBeTruthy();
    expect(gateway.live.policy.identity_mappings).toBeUndefined();
    fireEvent.click(within(review).getByRole('button', { name: 'Confirm publish' }));
    await screen.findByText('Draft published', undefined, WAIT);
    expect(gateway.live.policy.identity_mappings).toEqual([
      { id: 'mapping-1', issuer: 'https://idp.example', grant_roles: ['support'] },
    ]);
  });

  it('edits a rule in a structured editor and validates the exact text as it is typed', async () => {
    const gateway = fakeGateway();
    gateway.validate = (source) => {
      const document = JSON.parse(source) as { rules: Array<{ path: string }> };
      return document.rules[0].path.includes(' ')
        ? jsonResponse(400, {
            valid: false,
            errors: ['/rules/0/path: invalid path'],
            schema_version: '1.0.0',
            diagnostics: [
              diagnostic({
                code: 'rule_path_invalid',
                pointer: '/rules/0/path',
                element_id: 'allow-billing',
                message: 'The path pattern is not valid.',
                remediation: 'Write an absolute path pattern without spaces.',
              }),
            ],
          })
        : jsonResponse(200, validInspection());
    };
    renderStudio(gateway);
    await openDraft();

    fireEvent.click(screen.getByRole('tab', { name: /HTTP and MCP rules/ }));
    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/billing/{id} x' },
    });

    // Beside the field, and in the diagnostics list.
    expect(
      await screen.findAllByText('The path pattern is not valid.', undefined, WAIT),
    ).toHaveLength(2);
    const sent = gateway.requests('POST', '/v1/admin/policy/validate').at(-1);
    expect(sent?.body).toBe(
      JSON.stringify(
        {
          ...draftPolicy(),
          rules: [{ ...draftPolicy().rules[0], path: '/billing/{id} x' }],
        },
        null,
        2,
      ),
    );
    const path = screen.getByLabelText('Path pattern');
    expect(path.getAttribute('aria-invalid')).toBe('true');
    expect(screen.getByText('Invalid: 1 error.')).toBeTruthy();
    expect(screen.getByRole('tab', { name: 'HTTP and MCP rules, 1 problem' })).toBeTruthy();
    expect(screen.getAllByText('Write an absolute path pattern without spaces.').length).toBe(2);

    fireEvent.click(screen.getByRole('tab', { name: /Overview/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Show in editor: /rules/0/path' }));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText('Path pattern')));
    expect(screen.getByText('Unsaved edits', { selector: '.result-count' })).toBeTruthy();
  });

  it('keeps only the validation answer for the text still on screen', async () => {
    const gateway = fakeGateway();
    const pending: Array<(response: Response) => void> = [];
    renderStudio(gateway);
    await openDraft();
    await screen.findByText('Valid: the gateway reports no diagnostics.', undefined, WAIT);
    gateway.validate = () =>
      new Promise<Response>((resolve) => {
        pending.push(resolve);
      });

    fireEvent.click(screen.getByRole('tab', { name: /Overview/ }));
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'first' } });
    await waitFor(() => expect(pending).toHaveLength(1), WAIT);
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'second' } });
    await waitFor(() => expect(pending).toHaveLength(2), WAIT);

    pending[1](jsonResponse(200, validInspection()));
    pending[0](
      jsonResponse(400, {
        valid: false,
        diagnostics: [diagnostic({ pointer: '/id', message: 'Stale answer.' })],
      }),
    );

    expect(
      await screen.findByText('Valid: the gateway reports no diagnostics.', undefined, WAIT),
    ).toBeTruthy();
    expect(screen.queryByText('Stale answer.')).toBeNull();
  });

  it('opens the selected rule, wraps its time window and saves only the draft revision', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway, '/policy/studio?rule_id=allow-billing');
    await openDraft();
    const condition = screen.getByRole('group', { name: 'Additional policy condition' });
    expect(document.activeElement).toBe(condition);
    expect(gateway.requests('POST', '/v1/admin/policy/drafts')).toHaveLength(0);
    fireEvent.click(within(condition).getByRole('button', { name: 'Add time window condition' }));
    fireEvent.change(screen.getByLabelText('Until (exclusive)'), {
      target: { value: '2027-01-01T00:00:00Z' },
    });
    fireEvent.click(screen.getByText('Change condition structure'));
    fireEvent.click(screen.getByRole('button', { name: 'Wrap in Not' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
    await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
    const patch = gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`)[0];
    expect(patch.headers.get('If-Match')).toBe(draftEtag(DRAFT_ID, 1));
    expect(JSON.parse(patch.body ?? '{}').policy.rules).toEqual([
      { ...draftPolicy().rules[0], conditions: { not: { time_window: { until: '2027-01-01T00:00:00Z' } } } },
    ]);
    expect(gateway.live.etag).toBe(LIVE_ETAG);
  });

  it('reports when a selected rule is absent from the opened revision', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway, '/policy/studio?rule_id=absent');
    await openDraft();
    expect(await screen.findByText('Rule could not be selected')).toBeTruthy();
    expect(gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`)).toHaveLength(0);
  });

  it('keeps duplicate members in raw Source instead of rewriting the parsed condition', async () => {
    const gateway = fakeGateway();
    const duplicate = diagnostic({
      code: 'duplicate_member', pointer: '/rules/0/conditions',
      message: 'A policy member occurs twice.', remediation: 'Keep a single condition.',
    });
    gateway.validate = () => jsonResponse(400, { valid: false, diagnostics: [duplicate] });
    renderStudio(gateway);
    await openDraft();
    fireEvent.click(screen.getByRole('tab', { name: /^Source/ }));
    const raw = '{"schema_version":"1.0.0","rules":[{"id":"a","path":"/a","action":"deny","conditions":{"time_window":{}},"conditions":{"source_network":{"cidrs":[]}}}]}';
    fireEvent.change(screen.getByLabelText('Policy document (JSON)'), { target: { value: raw } });
    fireEvent.click(screen.getByRole('tab', { name: /HTTP and MCP rules/ }));
    expect(screen.queryByText('Change condition structure')).toBeNull();
    await screen.findByText('Invalid: 1 error.', undefined, WAIT);
    expect(screen.getByText('Validate the edits in Source before changing this condition here.')).toBeTruthy();
    fireEvent.click(screen.getByRole('tab', { name: /^Source/ }));
    expect((screen.getByLabelText('Policy document (JSON)') as HTMLTextAreaElement).value).toBe(raw);
  });

  it('moves focus from a gateway diagnostic to the nested condition field', async () => {
    const gateway = fakeGateway();
    const record = gateway.drafts.get(DRAFT_ID)!;
    record.policy.rules = [{
      ...draftPolicy().rules[0],
      conditions: { all: [{ source_network: { cidrs: ['192.0.2.0/24'] } }, { time_window: { until: 'later' } }] },
    }];
    const pointer = '/rules/0/conditions/all/1/time_window/until';
    gateway.validate = () => jsonResponse(400, { valid: false, diagnostics: [
      diagnostic({ pointer, message: 'The time bound is invalid.', remediation: 'Use a UTC timestamp.' }),
    ] });
    renderStudio(gateway);
    await openDraft();
    fireEvent.click(await screen.findByRole('button', { name: `Show in editor: ${pointer}` }, WAIT));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText('Until (exclusive)')));
  });

  it('clears an uncommitted CIDR when opening another draft with the same rule', async () => {
    const gateway = fakeGateway();
    const first = gateway.drafts.get(DRAFT_ID)!;
    const secondId = `pd_${'b'.repeat(32)}`;
    first.policy.rules = [{
      ...draftPolicy().rules[0], conditions: { source_network: { cidrs: ['192.0.2.0/24'] } },
    }];
    gateway.drafts.set(secondId, { ...first, policy: structuredClone(first.policy) });
    renderStudio(gateway, '/policy/studio?rule_id=allow-billing');
    await openDraft();
    const input = screen.getByLabelText('Source networks') as HTMLInputElement;
    fireEvent.change(input, { target: { value: '198.51.100.0/24' } });
    fireEvent.click(screen.getByRole('button', { name: `Open draft ${secondId}` }));
    await waitFor(() => expect((screen.getByLabelText('Source networks') as HTMLInputElement).value).toBe(''));
    expect(gateway.requests('PATCH', `/v1/admin/policy/drafts/${secondId}`)).toHaveLength(0);
  });

  it('saves under the draft ETag and offers explicit choices when the draft changed elsewhere', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await openDraft();

    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'renamed' } });
    gateway.bumpDraft(DRAFT_ID);
    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));

    expect(await screen.findByText('The draft changed elsewhere', undefined, WAIT)).toBeTruthy();
    expect((screen.getByLabelText('Policy id') as HTMLInputElement).value).toBe('renamed');
    const firstPatch = gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`)[0];
    expect(firstPatch.headers.get('If-Match')).toBe(draftEtag(DRAFT_ID, 1));

    fireEvent.click(screen.getByRole('button', { name: 'Keep my edits and save over it' }));

    expect(await screen.findByText('Revision 3 saved. The live policy is unchanged.', undefined, WAIT)).toBeTruthy();
    const patches = gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`);
    expect(patches).toHaveLength(2);
    expect(patches[1].headers.get('If-Match')).toBe(draftEtag(DRAFT_ID, 2));
    expect(JSON.parse(patches[1].body ?? '{}')).toMatchObject({ policy: { id: 'renamed' } });
    expect(gateway.live.etag).toBe(LIVE_ETAG);
  });

  it('publishes only a saved, valid draft, after confirmation, bound to the reviewed revisions', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await openDraft();

    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'next' } });
    const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
    expect(publish.disabled).toBe(true);
    expect(
      screen.getByText('Save your edits first: only the saved draft is published.'),
    ).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
    await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
    await screen.findByText('Valid: the gateway reports no diagnostics.', undefined, WAIT);
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);

    fireEvent.click(publish);
    const confirmation = screen.getByRole('group', { name: 'Publish this draft?' });
    expect(within(confirmation).getByText(/Changed sections: policy id\./)).toBeTruthy();
    fireEvent.keyDown(confirmation, { key: 'Escape' });
    await waitFor(() => expect(document.activeElement).toBe(publish));

    fireEvent.click(publish);
    fireEvent.click(screen.getByRole('button', { name: 'Confirm publish' }));

    expect(await screen.findByText('Draft published', undefined, WAIT)).toBeTruthy();
    const [request] = gateway.requests('POST', `/v1/admin/policy/drafts/${DRAFT_ID}/publish`);
    expect(request.headers.get('If-Match')).toBe(LIVE_ETAG);
    expect(request.headers.get('X-GreenGateway-Policy-Draft-ETag')).toBe(draftEtag(DRAFT_ID, 2));
    expect(request.headers.get('X-GreenGateway-Resource-Snapshot')).toBe(SNAPSHOT_DIGEST);
    expect(request.body).toBeNull();
    expect(gateway.live.policy).toMatchObject({ id: 'next' });
  });

  it.each(['policy_risks_unacknowledged', 'policy_risk_acknowledgement_stale'])(
    'asks for the risks to be reviewed again on %s, and publishes nothing by itself',
    async (reason) => {
      const gateway = fakeGateway();
      gateway.validate = () =>
        jsonResponse(200, { ...validInspection(), diagnostics: [allowDefaultRisk()] });
      renderStudio(gateway);
      await openDraft();
      fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'next' } });
      fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
      await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
      const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
      await waitFor(() => expect(publish.disabled).toBe(false), WAIT);
      fireEvent.click(publish);
      const validations = gateway.requests('POST', '/v1/admin/policy/validate').length;
      gateway.publishRefusal = refusal(409, reason);
      fireEvent.click(screen.getByRole('button', { name: 'Confirm publish' }));

      expect(await screen.findByText('Review the risks again', undefined, WAIT)).toBeTruthy();
      await waitFor(
        () =>
          expect(gateway.requests('POST', '/v1/admin/policy/validate').length).toBeGreaterThan(
            validations,
          ),
        WAIT,
      );
      expect(
        gateway.requests('POST', `/v1/admin/policy/drafts/${DRAFT_ID}/publish`),
      ).toHaveLength(1);
    },
  );

  it('names the risks a publication carries and validates again when resources moved', async () => {
    const gateway = fakeGateway();
    const acknowledgement = {
      risks: [{ code: 'default_action_allow', pointer: '/default_action' }],
      issued_at: '2026-12-23T03:00:00Z',
    };
    gateway.validate = () =>
      jsonResponse(200, {
        ...validInspection(),
        risk_acknowledgement: acknowledgement,
        diagnostics: [
          diagnostic({
            code: 'default_action_allow',
            severity: 'risk',
            pointer: '/default_action',
            message: 'Requests that no rule or route matches are allowed.',
            remediation: 'Set default_action to deny.',
            blocks: { simulation: false, tests: false, publication: false, evidence: false },
          }),
        ],
      });
    renderStudio(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'next' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
    await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
    expect(await screen.findByText('Valid, with 1 risk.', undefined, WAIT)).toBeTruthy();
    const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);

    fireEvent.click(publish);
    const confirmation = screen.getByRole('group', { name: 'Publish this draft?' });
    expect(
      within(confirmation).getByText(/Requests that no rule or route matches are allowed\./),
    ).toBeTruthy();
    expect(within(confirmation).getByText('Confirming acknowledges it under your name.')).toBeTruthy();

    const validations = gateway.requests('POST', '/v1/admin/policy/validate').length;
    gateway.publishRefusal = refusal(409, 'resource_snapshot_stale');
    fireEvent.click(screen.getByRole('button', { name: 'Confirm publish' }));

    expect(
      await screen.findByText('Resources changed since validation', undefined, WAIT),
    ).toBeTruthy();
    // What was confirmed is exactly what the gateway issued for that review.
    const [sent] = gateway.requests('POST', `/v1/admin/policy/drafts/${DRAFT_ID}/publish`);
    expect(JSON.parse(sent.body ?? '{}')).toEqual({ risk_acknowledgement: acknowledgement });
    await waitFor(
      () =>
        expect(gateway.requests('POST', '/v1/admin/policy/validate').length).toBeGreaterThan(
          validations,
        ),
      WAIT,
    );
    expect(gateway.live.etag).toBe(LIVE_ETAG);
  });

  it('says whether the resources a draft was saved against changed, and validates again when that refuses a publication', async () => {
    const gateway = fakeGateway();
    const saved = gateway.drafts.get(DRAFT_ID);
    if (saved === undefined) throw new Error('the fake gateway holds the draft');
    saved.resource_freshness = { status: 'stale', reasons: ['tools_changed', 'egress_changed'] };
    renderStudio(gateway);
    await openDraft();
    expect(await screen.findByText('Resources since last save', undefined, WAIT)).toBeTruthy();
    expect(screen.getByText('Review again')).toBeTruthy();
    expect(
      screen.getByText(/the registered tools changed; the egress controls changed/),
    ).toBeTruthy();

    const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'next' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
    await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);
    fireEvent.click(publish);
    const validations = gateway.requests('POST', '/v1/admin/policy/validate').length;
    gateway.publishRefusal = refusal(409, 'policy_draft_resources_stale');
    fireEvent.click(screen.getByRole('button', { name: 'Confirm publish' }));
    expect(
      await screen.findByText('Resources changed since validation', undefined, WAIT),
    ).toBeTruthy();
    await waitFor(
      () =>
        expect(gateway.requests('POST', '/v1/admin/policy/validate').length).toBeGreaterThan(
          validations,
        ),
      WAIT,
    );
    expect(gateway.live.etag).toBe(LIVE_ETAG);
  });

  it('a publication refused by the required stored suite names its status and counts and offers running the stored suite', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, 'admin:policy:simulate'] });
    renderStudio(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'next' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
    await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
    const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);
    fireEvent.click(publish);
    gateway.publishRefusal = jsonResponse(422, {
      error: 'the stored policy test suite this deployment requires did not pass against this policy; nothing was written',
      reason: 'policy_tests_required_failed',
      required_tests: {
        status: 'failed',
        suite_version: 3,
        suite_etag: '"sha256:suite-3"',
        summary: { total: 4, passed: 3, failed: 1, incomplete: 0, errors: 0 },
      },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm publish' }));

    const refused = await screen.findByText('Not published: the required test suite did not pass', undefined, WAIT);
    const panel = refused.closest('.policy-studio-problem') as HTMLElement;
    expect(within(panel).getByText(/At least one case did not give the expected answer/)).toBeTruthy();
    expect(within(panel).getByText(/stored suite version 3/)).toBeTruthy();
    expect(within(panel).getByText(/4 cases: 3 passed, 1 failed, 0 incomplete, 0 errors/)).toBeTruthy();
    expect(within(panel).getByText(/Nothing was published and the live policy is unchanged/)).toBeTruthy();
    expect(gateway.live.etag).toBe(LIVE_ETAG);

    fireEvent.click(within(panel).getByRole('button', { name: 'Run the stored suite against this draft' }));
    await waitFor(() =>
      expect(screen.getByRole('tab', { name: 'Test' }).getAttribute('aria-selected')).toBe('true'),
    );
    expect((screen.getByRole('radio', { name: /The open draft/ }) as HTMLInputElement).checked).toBe(true);
    // The run is pinned to the version that refused the publication.
    await waitFor(
      () => expect(gateway.requests('POST', '/v1/admin/policy/tests/runs')).toHaveLength(1),
      WAIT,
    );
    const [run] = gateway.requests('POST', '/v1/admin/policy/tests/runs');
    expect(JSON.parse(run.body ?? '{}').suite).toEqual({ source: 'stored', etag: '"sha256:suite-3"' });
  });

  it('a publication refused because the required suite could not be read is a definite refusal with nothing to run', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, 'admin:policy:simulate'] });
    renderStudio(gateway);
    await publishRefusedWith(
      gateway,
      jsonResponse(503, {
        error: 'the policy test suite store is unavailable; nothing was written',
        reason: 'policy_tests_unavailable',
        required_tests: { status: 'suite_unavailable', suite_version: null, suite_etag: null, summary: null },
      }),
    );
    const refused = await screen.findByText(
      'Not published: the required test suite could not be read',
      undefined,
      WAIT,
    );
    const panel = refused.closest('.policy-studio-problem') as HTMLElement;
    expect(within(panel).getByText(/Nothing was published and the live policy is unchanged/)).toBeTruthy();
    expect(within(panel).getByText(/Check that the gateway has a suite store configured/)).toBeTruthy();
    expect(within(panel).queryByRole('button', { name: 'Run the stored suite against this draft' })).toBeNull();
    expect(screen.queryByText(/did not confirm the publication/)).toBeNull();
  });

  it('a stored run asked from a refused publication that cannot start says why', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, 'admin:policy:simulate'] });
    gateway.validate = () =>
      jsonResponse(200, {
        ...validInspection(),
        diagnostics: [
          diagnostic({
            severity: 'warning',
            blocks: { simulation: true, tests: true, publication: false, evidence: false },
          }),
        ],
      });
    renderStudio(gateway);
    await publishRefusedWith(
      gateway,
      jsonResponse(422, {
        error: 'the stored policy test suite this deployment requires did not pass against this policy; nothing was written',
        reason: 'policy_tests_required_failed',
        required_tests: {
          status: 'failed',
          suite_version: 3,
          suite_etag: '"sha256:suite-3"',
          summary: { total: 1, passed: 0, failed: 1, incomplete: 0, errors: 0 },
        },
      }),
    );
    const refused = await screen.findByText('Not published: the required test suite did not pass', undefined, WAIT);
    const panel = refused.closest('.policy-studio-problem') as HTMLElement;
    fireEvent.click(within(panel).getByRole('button', { name: 'Run the stored suite against this draft' }));
    const tests = screen.getByRole('tabpanel', { name: 'Test' });
    expect(await within(tests).findByText('The stored suite did not run', undefined, WAIT)).toBeTruthy();
    expect(within(tests).getAllByText(/rule out a test run/).length).toBeGreaterThan(0);
    expect(gateway.requests('POST', '/v1/admin/policy/tests/runs')).toEqual([]);
  });

  it('a publication refused because no suite is stored offers no run of it', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, 'admin:policy:simulate'] });
    renderStudio(gateway);
    await publishRefusedWith(
      gateway,
      jsonResponse(422, {
        error: 'the stored policy test suite this deployment requires did not pass against this policy; nothing was written',
        reason: 'policy_tests_required_failed',
        required_tests: { status: 'suite_missing', suite_version: null, suite_etag: null, summary: null },
      }),
    );
    const refused = await screen.findByText('Not published: the required test suite did not pass', undefined, WAIT);
    const panel = refused.closest('.policy-studio-problem') as HTMLElement;
    expect(within(panel).getByText(/There is no suite to run/)).toBeTruthy();
    expect(within(panel).queryByRole('button', { name: 'Run the stored suite against this draft' })).toBeNull();
  });

  it('a 503 without required_tests, or a plain 500, still leaves a publication unknown', async () => {
    const answers = [
      jsonResponse(503, { error: 'unavailable', reason: 'policy_tests_unavailable' }),
      jsonResponse(500, { error: 'internal error' }),
    ];
    for (const answer of answers) {
      const gateway = fakeGateway({ permissions: [READ, WRITE, 'admin:policy:simulate'] });
      renderStudio(gateway);
      await publishRefusedWith(gateway, answer);
      expect(await screen.findByText(/did not confirm the publication/, undefined, WAIT)).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Check the draft on the gateway' })).toBeTruthy();
      expect(screen.queryByText(/Not published: the required test suite/)).toBeNull();
      cleanup();
    }
  });

  it('answers each refused publication as its code says and never sends it again', async () => {
    const PUBLISH = `/v1/admin/policy/drafts/${DRAFT_ID}/publish`;
    // Each row in its own render, as for draft saves. 503 and 500 are
    // covered by the test above.
    const rows: Array<{ status: number | null; body?: Record<string, unknown>; shows: string; hides: string[] }> = [
      { status: 403, body: { error: 'x5 forbidden' }, shows: 'Policy write permission required', hides: ['x5 forbidden'] },
      { status: 409, body: { error: 'x5 conflict' }, shows: 'x5 conflict', hides: [] },
      {
        status: 412,
        body: { reason: 'policy_draft_etag_mismatch' },
        shows:
          'The draft changed in another tab or session since it was opened here, so it was not published. Load the saved draft and review it first.',
        hides: [],
      },
      { status: 413, body: { error: 'x5 too large' }, shows: 'The candidate is larger than a draft may be.', hides: ['x5 too large'] },
      { status: 422, body: { error: 'x5 unprocessable' }, shows: 'x5 unprocessable', hides: [] },
      {
        status: 428,
        body: { error: 'x5 revision required' },
        shows: 'The request lacked the revision it is bound to. Reload the Policy Studio.',
        hides: ['x5 revision required'],
      },
      { status: 429, body: { error: 'x5 busy' }, shows: 'x5 busy', hides: [] },
      { status: null, shows: 'did not confirm the publication', hides: [] },
    ];
    for (const { status, body, shows, hides } of rows) {
      cleanup();
      clearMemoryToken();
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const gateway = fakeGateway();
      if (status === null) {
        // Only the publication's answer is lost; every other request is answered.
        const fetchNormally = gateway.fetch.getMockImplementation()!;
        gateway.fetch.mockImplementation((input, init) => {
          const path = new URL(String(input), 'http://localhost').pathname;
          if (init?.method === 'POST' && path === PUBLISH) {
            gateway.log.push({ method: 'POST', path, headers: new Headers(init.headers), body: null });
            return Promise.reject(new TypeError('Failed to fetch'));
          }
          return fetchNormally(input, init);
        });
      }
      renderStudio(gateway);
      await publishRefusedWith(gateway, jsonResponse(status ?? 500, body ?? {}));

      if (status === null) {
        expect(await screen.findByText(new RegExp(shows), undefined, WAIT)).toBeTruthy();
        expect(screen.getByRole('button', { name: 'Check the draft on the gateway' })).toBeTruthy();
      } else {
        expect(await screen.findByText(shows, undefined, WAIT)).toBeTruthy();
      }
      await waitFor(() => expect(gateway.requests('POST', PUBLISH)).toHaveLength(1), WAIT);
      for (const hidden of hides) {
        expect(document.body.textContent, `${status} ${hidden}`).not.toContain(hidden);
      }
      await letTimersRun();
      expect(gateway.requests('POST', PUBLISH), String(status)).toHaveLength(1);
      vi.useRealTimers();
    }

    // A 401 ends the session, and the admin shell replaces the Studio.
    cleanup();
    clearMemoryToken();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const gateway = fakeGateway();
    renderShell(gateway);
    await publishRefusedWith(gateway, jsonResponse(401, { error: 'unauthorized' }));
    expect(await screen.findByRole('heading', { name: 'Admin session expired' }, WAIT)).toBeTruthy();
    await waitFor(() => expect(gateway.requests('POST', PUBLISH)).toHaveLength(1), WAIT);
    await letTimersRun();
    expect(gateway.requests('POST', PUBLISH)).toHaveLength(1);
    // Nine renders, each saving and publishing a draft.
  }, 30_000);

  it('withdraws a publish confirmation when the draft changes and publishes only what was reviewed', async () => {
    const gateway = fakeGateway();
    gateway.drafts.get(DRAFT_ID)!.policy = { ...draftPolicy(), default_action: 'allow' };
    gateway.validate = (source) =>
      jsonResponse(200, {
        ...validInspection(),
        diagnostics:
          (JSON.parse(source) as { default_action?: string }).default_action === 'allow'
            ? [allowDefaultRisk()]
            : [],
      });
    renderStudio(gateway);
    await openDraft();
    expect(await screen.findByText('Valid, with 1 risk.', undefined, WAIT)).toBeTruthy();
    const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);

    fireEvent.click(publish);
    expect(
      within(screen.getByRole('group', { name: 'Publish this draft?' })).getByText(
        /no rule or route matches are allowed/,
      ),
    ).toBeTruthy();

    // Still in the confirmation, the saved allow default is switched to
    // deny without saving: the confirmation goes, and nothing is published.
    fireEvent.click(
      within(screen.getByRole('group', { name: 'Default action' })).getByRole('radio', {
        name: /^Deny/,
      }),
    );
    expect(screen.queryByRole('group', { name: 'Publish this draft?' })).toBeNull();
    expect(publish.disabled).toBe(true);
    expect(
      await screen.findByText('Valid: the gateway reports no diagnostics.', undefined, WAIT),
    ).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Confirm publish' })).toBeNull();

    // Discarding the edit leaves nothing to confirm until the saved text
    // has been validated again.
    fireEvent.click(screen.getByRole('button', { name: 'Discard edits' }));
    expect(screen.getByText('Wait for the gateway to validate the saved draft.')).toBeTruthy();
    expect(publish.disabled).toBe(true);
    expect(await screen.findByText('Valid, with 1 risk.', undefined, WAIT)).toBeTruthy();
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);

    // A new validation answer withdraws it too.
    fireEvent.click(publish);
    fireEvent.click(screen.getByRole('button', { name: 'Validate again' }));
    expect(screen.queryByRole('group', { name: 'Publish this draft?' })).toBeNull();
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);
    expect(gateway.requests('POST', `/v1/admin/policy/drafts/${DRAFT_ID}/publish`)).toHaveLength(0);

    fireEvent.click(publish);
    const confirmation = screen.getByRole('group', { name: 'Publish this draft?' });
    expect(within(confirmation).getByText(/no rule or route matches are allowed/)).toBeTruthy();
    fireEvent.click(within(confirmation).getByRole('button', { name: 'Confirm publish' }));

    expect(await screen.findByText('Draft published', undefined, WAIT)).toBeTruthy();
    const publications = gateway.requests('POST', `/v1/admin/policy/drafts/${DRAFT_ID}/publish`);
    expect(publications).toHaveLength(1);
    expect(publications[0].headers.get('X-GreenGateway-Policy-Draft-ETag')).toBe(
      draftEtag(DRAFT_ID, 1),
    );
    expect(publications[0].headers.get('X-GreenGateway-Resource-Snapshot')).toBe(SNAPSHOT_DIGEST);
    expect(gateway.live.policy).toMatchObject({ default_action: 'allow' });
  });

  it('shows a stale base and rebases only when asked, without merging', async () => {
    const gateway = fakeGateway();
    gateway.live = { policy: { ...draftPolicy(), default_action: 'allow' }, etag: '"sha256:live-2"' };
    renderStudio(gateway);
    await openDraft();

    expect(screen.getByText('Stale: the live policy changed')).toBeTruthy();
    expect(
      screen.getByText(
        'The live policy changed after this draft was pinned. Review it and rebase the draft first.',
      ),
    ).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Rebase onto live policy' }));
    const confirmation = screen.getByRole('group', { name: 'Rebase this draft onto the live policy?' });
    expect(within(confirmation).getByText(/Rebasing does not merge/)).toBeTruthy();
    expect(within(confirmation).getByText(/default action/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Confirm rebase' }));

    expect(await screen.findByText('Draft rebased', undefined, WAIT)).toBeTruthy();
    const [patch] = gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`);
    expect(JSON.parse(patch.body ?? '{}')).toEqual({ base_etag: '"sha256:live-2"' });
    expect(screen.getByText('Current')).toBeTruthy();
  });

  it('reports a refused stale publication without changing anything', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'next' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
    await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
    const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
    await waitFor(() => expect(publish.disabled).toBe(false), WAIT);

    gateway.live = { policy: { ...draftPolicy(), default_action: 'allow' }, etag: '"sha256:live-9"' };
    fireEvent.click(publish);
    fireEvent.click(screen.getByRole('button', { name: 'Confirm publish' }));

    expect(await screen.findByText('The live policy changed', undefined, WAIT)).toBeTruthy();
    expect(gateway.live.etag).toBe('"sha256:live-9"');
    await waitFor(() => expect(screen.getByText('Stale: the live policy changed')).toBeTruthy());
  });

  it('treats a lost save answer as unknown and reads the draft instead of retrying', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'lost' } });
    gateway.failNext('PATCH', new TypeError('Failed to fetch'));

    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));

    expect(await screen.findByText('Outcome unknown', undefined, WAIT)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Check the draft on the gateway' }));
    expect(await screen.findByText('Draft not saved', undefined, WAIT)).toBeTruthy();
    expect(gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`)).toHaveLength(1);
    expect((screen.getByLabelText('Policy id') as HTMLInputElement).value).toBe('lost');
  });

  it('answers each refused draft save as its code says and never sends it again', async () => {
    // Each row in its own render: a 403 leaves writes refused for the life
    // of the view and empties the capabilities. 401, a lost answer and 412
    // are covered by their own tests above and below.
    const rows: Array<{ status: number; body: Record<string, unknown>; shows: string; hides: string[] }> = [
      { status: 403, body: { error: 'x5 forbidden' }, shows: 'Policy write permission required', hides: ['x5 forbidden'] },
      { status: 409, body: { error: '<b>x5 conflict</b>' }, shows: '<b>x5 conflict</b>', hides: [] },
      { status: 413, body: { error: 'x5 too large' }, shows: 'The candidate is larger than a draft may be.', hides: ['x5 too large'] },
      { status: 422, body: { error: 'x5 unprocessable' }, shows: 'x5 unprocessable', hides: [] },
      {
        status: 428,
        body: { error: 'x5 revision required' },
        shows: 'The request lacked the revision it is bound to. Reload the Policy Studio.',
        hides: ['x5 revision required'],
      },
      { status: 429, body: { error: 'x5 busy' }, shows: 'x5 busy', hides: [] },
      {
        status: 503,
        body: { reason: 'policy_drafts_unavailable', error: 'x5 drafts down' },
        shows: 'x5 drafts down',
        hides: ['Outcome unknown'],
      },
      {
        status: 503,
        body: { error: 'x5 unavailable' },
        shows:
          'The gateway did not confirm the save, so it may or may not have been written. Your edits are kept here. Check the draft before saving again.',
        hides: ['x5 unavailable'],
      },
    ];
    for (const { status, body, shows, hides } of rows) {
      cleanup();
      clearMemoryToken();
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const gateway = fakeGateway();
      renderStudio(gateway);
      await openDraft();
      fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'x5-edit' } });
      gateway.answerNext('PATCH', jsonResponse(status, body));

      fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));

      expect(await screen.findByText(shows, undefined, WAIT)).toBeTruthy();
      await waitFor(
        () => expect(gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`)).toHaveLength(1),
        WAIT,
      );
      for (const hidden of hides) {
        expect(document.body.textContent, `${status} ${hidden}`).not.toContain(hidden);
      }
      // Server text is text, never markup.
      expect(document.querySelector('b')).toBeNull();
      if (status !== 403) {
        // A 403 empties the capabilities, which hides the editor until the
        // throttled reload; every other refusal keeps the edit on screen.
        expect((screen.getByLabelText('Policy id') as HTMLInputElement).value, String(status)).toBe('x5-edit');
      }
      await letTimersRun();
      expect(gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`), String(status)).toHaveLength(1);
      vi.useRealTimers();
    }
  });

  it('settles a lost publication answer by reading, never by publishing again', async () => {
    const PUBLISH = `/v1/admin/policy/drafts/${DRAFT_ID}/publish`;
    const rows = [
      { applied: true, shows: /The gateway confirms the publication/, live: '"sha256:live-2"' },
      { applied: false, shows: /As of now the draft is still open/, live: LIVE_ETAG },
    ];
    for (const { applied, shows, live } of rows) {
      cleanup();
      clearMemoryToken();
      const gateway = fakeGateway();
      const fetchNormally = gateway.fetch.getMockImplementation()!;
      gateway.fetch.mockImplementation(async (input, init) => {
        const path = new URL(String(input), 'http://localhost').pathname;
        if (init?.method !== 'POST' || path !== PUBLISH) {
          return fetchNormally(input, init);
        }
        if (applied) {
          await fetchNormally(input, init);
        } else {
          gateway.log.push({ method: 'POST', path, headers: new Headers(init.headers), body: null });
        }
        throw new TypeError('Failed to fetch');
      });
      renderStudio(gateway);
      await openDraft();
      fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'next' } });
      fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
      await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
      const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
      await waitFor(() => expect(publish.disabled).toBe(false), WAIT);
      fireEvent.click(publish);
      fireEvent.click(screen.getByRole('button', { name: 'Confirm publish' }));

      expect(await screen.findByText(/did not confirm the publication/, undefined, WAIT)).toBeTruthy();
      expect(screen.queryByText('Draft published')).toBeNull();
      fireEvent.click(screen.getByRole('button', { name: 'Check the draft on the gateway' }));

      expect(await screen.findByText(shows, undefined, WAIT), `applied: ${applied}`).toBeTruthy();
      expect(gateway.live.etag).toBe(live);
      expect(gateway.requests('POST', PUBLISH)).toHaveLength(1);
    }
  });

  it('keeps the edits of an expired draft and saves them as a new draft only when asked', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'kept' } });
    gateway.expire(DRAFT_ID);

    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));

    expect(
      await screen.findByText('This draft expired on the gateway. Your edits are kept here.', undefined, WAIT),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Save my edits as a new draft' }));
    expect(await screen.findByText('Draft created', undefined, WAIT)).toBeTruthy();
    const [create] = gateway.requests('POST', '/v1/admin/policy/drafts');
    expect(create.headers.get('If-Match')).toBe(LIVE_ETAG);
    expect(JSON.parse(create.body ?? '{}')).toMatchObject({ policy: { id: 'kept' } });
  });

  it('holds unsaved edits while signed out and restores them once the gateway answers their draft', async () => {
    const gateway = fakeGateway();
    renderShell(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'held-candidate' } });

    await endSessionOnSave(gateway);

    // The ended session replaces the Studio; only the notice says what is held.
    expect(screen.queryByLabelText('Policy id')).toBeNull();
    expect(document.body.textContent).not.toContain('held-candidate');
    expect(screen.getByText(/Only your unsaved Policy Studio edits are still held/)).toBeTruthy();
    // Leaving the page would discard them, so it asks first.
    const unload = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(unload);
    expect(unload.defaultPrevented).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Check session' }));

    expect(await screen.findByText('Unsaved edits restored', undefined, WAIT)).toBeTruthy();
    expect((screen.getByLabelText('Policy id') as HTMLInputElement).value).toBe('held-candidate');
    expect(screen.getByText('Unsaved edits', { selector: '.result-count' })).toBeTruthy();
    expect(heldPolicyEdits()).toBeNull();
    // Nothing is saved on the operator's behalf: the refused save is the only one.
    expect(gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`)).toHaveLength(1);
  });

  it('never shows held edits to a session their draft does not belong to', async () => {
    const gateway = fakeGateway();
    renderShell(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'held-candidate' } });
    await endSessionOnSave(gateway);
    const reads = gateway.requests('GET', `/v1/admin/policy/drafts/${DRAFT_ID}`).length;

    // Another principal signs in: the gateway answers that owner's draft as missing.
    gateway.drafts.clear();
    fireEvent.click(screen.getByRole('button', { name: 'Check session' }));

    await waitFor(() => expect(heldPolicyEdits()).toBeNull(), WAIT);
    expect(
      await screen.findByText(
        'You have no policy drafts. Create one from the live policy to start editing.',
        undefined,
        WAIT,
      ),
    ).toBeTruthy();
    expect(gateway.requests('GET', `/v1/admin/policy/drafts/${DRAFT_ID}`).length).toBeGreaterThan(
      reads,
    );
    expect(document.body.textContent).not.toContain('held-candidate');
    expect(screen.queryByText('Unsaved edits restored')).toBeNull();
  });

  it('restores held edits on the revision they were made on when the draft changed meanwhile', async () => {
    const gateway = fakeGateway();
    renderShell(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'held-candidate' } });
    await endSessionOnSave(gateway);
    gateway.bumpDraft(DRAFT_ID);

    fireEvent.click(screen.getByRole('button', { name: 'Check session' }));

    expect(
      await screen.findByText(
        /the draft changed in another tab or session while you were signed out/,
        undefined,
        WAIT,
      ),
    ).toBeTruthy();
    expect((screen.getByLabelText('Policy id') as HTMLInputElement).value).toBe('held-candidate');
    fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
    expect(
      await screen.findByText(
        'The draft changed in another tab or session since it was opened here. Your edits are kept here and were not saved.',
        undefined,
        WAIT,
      ),
    ).toBeTruthy();
    const patches = gateway.requests('PATCH', `/v1/admin/policy/drafts/${DRAFT_ID}`);
    expect(patches).toHaveLength(2);
    expect(patches[1].headers.get('If-Match')).toBe(draftEtag(DRAFT_ID, 1));
  });

  it('is read-only without admin:policy:write and shows egress without editing it', async () => {
    const gateway = fakeGateway({ permissions: [READ] });
    renderStudio(gateway);
    await openDraft();

    expect(screen.getByText('Read-only')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'New draft from live policy' })).toBeNull();
    expect((screen.getByLabelText('Policy id') as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByRole('button', { name: 'Save draft' }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByRole('tab', { name: /Egress/ }));
    const panel = screen.getByRole('tabpanel', { name: /Egress/ });
    expect(within(panel).getByText('api.example.com')).toBeTruthy();
    expect(within(panel).queryAllByRole('textbox')).toHaveLength(0);
    expect(within(panel).getByText('Read-only here')).toBeTruthy();
  });

  it('offers no policy change when the deployment configuration owns the policy', async () => {
    const gateway = fakeGateway();
    gateway.policyManaged = true;
    renderStudio(gateway);

    expect(await screen.findByText('Policy managed outside the admin UI')).toBeTruthy();
    expect(screen.queryByText('Read-only')).toBeNull();
    expect(screen.queryByRole('button', { name: 'New draft from live policy' })).toBeNull();

    await openDraft();
    expect((screen.getByLabelText('Policy id') as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByRole('button', { name: 'Save draft' }) as HTMLButtonElement).disabled).toBe(true);
    expect(gateway.log.every((request) => ['GET', 'HEAD'].includes(request.method)
      || request.path === '/v1/admin/policy/validate')).toBe(true);
  });

  it('reads the live policy again before saying the deployment owns it', async () => {
    const gateway = fakeGateway();
    // The first read was answered before the caller was granted write.
    gateway.policyManaged = true;
    gateway.onPolicyRead = () => { gateway.policyManaged = false; };
    renderStudio(gateway);

    expect(await screen.findByRole('button', { name: 'New draft from live policy' })).toBeTruthy();
    await waitFor(() => expect(gateway.requests('GET', '/v1/admin/policy')).toHaveLength(2));
    expect(screen.queryByText('Policy managed outside the admin UI')).toBeNull();
  });

  it('converts a 0.x draft through the gateway and lists what changed', async () => {
    const gateway = fakeGateway();
    const legacy = { ...draftPolicy(), schema_version: '0.1.0' };
    gateway.drafts.get(DRAFT_ID)!.policy = legacy;
    renderStudio(gateway);
    await openDraft();

    expect(screen.getByText('Not policy v1')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Convert to policy v1' }));

    expect(await screen.findByText('Converted to policy v1', undefined, WAIT)).toBeTruthy();
    const [convert] = gateway.requests('POST', '/v1/admin/policy/convert');
    expect(convert.body).toBe(JSON.stringify(legacy, null, 2));
    expect(screen.getByText('Policy v1')).toBeTruthy();
    expect(screen.getByText('Gave the rule a stable id.')).toBeTruthy();
    expect(screen.getByText('Unsaved edits', { selector: '.result-count' })).toBeTruthy();
  });

  it('asks before leaving with unsaved edits and keeps the draft out of browser storage', async () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const gateway = fakeGateway();
    renderStudio(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'unsaved' } });

    fireEvent.click(screen.getByRole('link', { name: 'Rulebase' }));
    expect(confirm).toHaveBeenCalledOnce();
    expect(screen.getByRole('heading', { name: 'Policy Studio' })).toBeTruthy();

    confirm.mockReturnValue(true);
    fireEvent.click(screen.getByRole('link', { name: 'Rulebase' }));
    expect(await screen.findByText('Rulebase page')).toBeTruthy();
    expect(setItem).not.toHaveBeenCalled();
    for (const request of gateway.log) {
      expect(request.path).not.toContain('unsaved');
    }
  });

  it('explains that drafts are unavailable when the gateway has no draft store', async () => {
    const gateway = fakeGateway();
    gateway.draftsUnavailable = true;
    renderStudio(gateway);

    expect(await screen.findByText('Policy drafts unavailable', undefined, WAIT)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'New draft from live policy' })).toBeNull();
  });
});

type LoggedRequest = {
  method: string;
  path: string;
  headers: Headers;
  body: string | null;
};

type DraftRecord = {
  revision: number;
  state: 'open' | 'published';
  base_etag: string;
  published_etag: string | null;
  resource_freshness?: Readonly<{ status: string; reasons: readonly string[] }>;
  policy: Record<string, unknown>;
  expired: boolean;
};

function fakeGateway({ permissions = [READ, WRITE] }: { permissions?: string[] } = {}) {
  const gateway = {
    // The deployment's configuration owns the policy: nobody may write it.
    policyManaged: false,
    onPolicyRead: () => {},
    live: { policy: draftPolicy() as Record<string, unknown>, etag: LIVE_ETAG },
    drafts: new Map<string, DraftRecord>([
      [
        DRAFT_ID,
        {
          revision: 1,
          state: 'open',
          base_etag: LIVE_ETAG,
          published_etag: null,
          policy: draftPolicy(),
          expired: false,
        },
      ],
    ]),
    draftsUnavailable: false,
    publishRefusal: null as Response | null,
    validate: (_source: string): Response | Promise<Response> =>
      jsonResponse(200, validInspection()),
    log: [] as LoggedRequest[],
    failures: [] as Array<{ method: string; error: Error }>,
    answers: [] as Array<{ method: string; response: Response }>,
    liveRevision: 1,
    requests(method: string, path: string) {
      return gateway.log.filter(
        (request) => request.method === method && request.path === path,
      );
    },
    bumpDraft(id: string) {
      const record = gateway.drafts.get(id);
      if (record) record.revision += 1;
    },
    expire(id: string) {
      const record = gateway.drafts.get(id);
      if (record) record.expired = true;
    },
    failNext(method: string, error: Error) {
      gateway.failures.push({ method, error });
    },
    answerNext(method: string, response: Response) {
      gateway.answers.push({ method, response });
    },
    fetch: vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? init.body : null;
      const headers = new Headers(init?.headers);
      gateway.log.push({ method, path: url.pathname, headers, body });
      const failure = gateway.failures.findIndex((entry) => entry.method === method);
      if (failure >= 0) {
        const [{ error }] = gateway.failures.splice(failure, 1);
        return Promise.reject(error);
      }
      const answer = gateway.answers.findIndex((entry) => entry.method === method);
      if (answer >= 0) {
        const [{ response }] = gateway.answers.splice(answer, 1);
        return Promise.resolve(response);
      }
      return Promise.resolve(gateway.answer(method, url.pathname, headers, body));
    }),
    answer(
      method: string,
      path: string,
      headers: Headers,
      body: string | null,
    ): Response | Promise<Response> {
      if (path === '/v1/admin/capabilities') {
        return jsonResponse(200, { permissions });
      }
      if (path === '/v1/admin/policy' && method === 'GET') {
        const answer = jsonResponse(200, gateway.live.policy, {
          ETag: gateway.live.etag,
          'x-greengateway-policy-write': String(
            permissions.includes(WRITE) && !gateway.policyManaged,
          ),
        });
        gateway.onPolicyRead();
        return answer;
      }
      if (path === '/v1/admin/policy/validate') {
        return gateway.validate(body ?? '');
      }
      if (path === '/v1/admin/policy/convert') {
        const source = JSON.parse(body ?? '{}') as Record<string, unknown>;
        return jsonResponse(200, {
          converted: true,
          source_schema_version: '0.1.0',
          schema_version: '1.0.0',
          diagnostics: [],
          parity: 'verified',
          changes: [
            {
              code: 'rule_id_assigned',
              pointer: '/rules/0',
              element_id: 'allow-billing',
              message: 'Gave the rule a stable id.',
            },
          ],
          policy: { ...source, schema_version: '1.0.0' },
        });
      }
      if (gateway.draftsUnavailable && path.startsWith('/v1/admin/policy/drafts')) {
        return jsonResponse(503, {
          error: 'policy drafts are unavailable',
          reason: 'policy_drafts_unavailable',
        });
      }
      if (path === '/v1/admin/policy/drafts' && method === 'GET') {
        return jsonResponse(200, {
          drafts: [...gateway.drafts.entries()]
            .filter(([, record]) => !record.expired)
            .map(([id, record]) => {
              const { policy: _policy, ...view } = draftView(id, record);
              return view;
            }),
          limits: {
            ttl_seconds: 86400,
            max_drafts_per_owner: 8,
            max_drafts: 128,
            max_candidate_bytes: 1048576,
          },
        });
      }
      if (path === '/v1/admin/policy/drafts' && method === 'POST') {
        if (headers.get('If-Match') !== gateway.live.etag) {
          return refusal(412, 'policy_etag_mismatch');
        }
        const request = JSON.parse(body ?? '{}') as { policy?: Record<string, unknown> };
        const id = `pd_${'b'.repeat(32)}`;
        const record: DraftRecord = {
          revision: 1,
          state: 'open',
          base_etag: gateway.live.etag,
          published_etag: null,
          policy: request.policy ?? gateway.live.policy,
          expired: false,
        };
        gateway.drafts.set(id, record);
        return draftResponse(201, id, record);
      }
      const match = /^\/v1\/admin\/policy\/drafts\/(pd_[0-9a-f]{32})(\/publish)?$/.exec(path);
      const id = match?.[1] ?? '';
      const record = gateway.drafts.get(id);
      if (!match || !record) {
        return match ? refusal(404, 'policy_draft_not_found') : jsonResponse(404, { error: 'not found' });
      }
      if (record.expired) {
        return refusal(410, 'policy_draft_expired');
      }
      if (match[2] && method === 'POST') {
        if (gateway.publishRefusal !== null) return gateway.publishRefusal;
        if (record.state === 'published') return refusal(409, 'policy_draft_published');
        if (headers.get('X-GreenGateway-Policy-Draft-ETag') !== draftEtag(id, record.revision)) {
          return refusal(412, 'policy_draft_etag_mismatch');
        }
        if (record.base_etag !== gateway.live.etag) return refusal(409, 'policy_draft_base_stale');
        if (headers.get('If-Match') !== gateway.live.etag) return refusal(412, 'policy_etag_mismatch');
        gateway.liveRevision += 1;
        gateway.live = { policy: record.policy, etag: `"sha256:live-${gateway.liveRevision}"` };
        record.state = 'published';
        record.published_etag = gateway.live.etag;
        return jsonResponse(200, gateway.live.policy, { ETag: gateway.live.etag });
      }
      if (method === 'GET') {
        return draftResponse(200, id, record);
      }
      if (headers.get('If-Match') !== draftEtag(id, record.revision)) {
        return refusal(412, 'policy_draft_etag_mismatch');
      }
      if (method === 'DELETE') {
        gateway.drafts.delete(id);
        return new Response(null, { status: 204 });
      }
      if (method === 'PATCH') {
        if (record.state === 'published') return refusal(409, 'policy_draft_published');
        const request = JSON.parse(body ?? '{}') as {
          policy?: Record<string, unknown>;
          base_etag?: string;
        };
        if (request.base_etag !== undefined && request.base_etag !== gateway.live.etag) {
          return refusal(412, 'policy_etag_mismatch');
        }
        record.revision += 1;
        record.policy = request.policy ?? record.policy;
        record.base_etag = request.base_etag ?? record.base_etag;
        return draftResponse(200, id, record);
      }
      return jsonResponse(405, { error: 'unexpected' });
    },
  };
  return gateway;
}

function draftView(id: string, record: DraftRecord) {
  return {
    draft_id: id,
    revision: record.revision,
    state: record.state,
    base_etag: record.base_etag,
    candidate_etag: `"sha256:candidate-${record.revision}"`,
    published_etag: record.published_etag,
    resource_freshness: record.resource_freshness,
    created_at: '2026-10-28T10:00:00Z',
    updated_at: '2026-10-28T10:05:00Z',
    expires_at: '2026-10-29T10:05:00Z',
    policy: record.policy,
  };
}

function draftResponse(status: number, id: string, record: DraftRecord): Response {
  return jsonResponse(status, draftView(id, record), {
    ETag: draftEtag(id, record.revision),
  });
}

function draftEtag(id: string, revision: number): string {
  return `"sha256:${id.slice(3, 7)}-r${revision}"`;
}

function refusal(status: number, reason: string): Response {
  return jsonResponse(status, { error: reason.replace(/_/g, ' '), reason });
}

function draftPolicy() {
  return {
    schema_version: '1.0.0',
    default_action: 'deny',
    enforcement_mode: 'enforce',
    roles: { support: { permissions: ['billing:read'] } },
    routes: [
      {
        id: 'billing',
        methods: ['GET'],
        path_prefix: '/billing/',
        permission: 'billing:read',
      },
    ],
    rules: [
      {
        id: 'allow-billing',
        methods: ['GET'],
        path: '/billing/{id}',
        principal: { roles: ['support'], issuers: [], auth_methods: [], principal_ids: [] },
        action: 'allow',
      },
    ],
    egress: { hosts: ['api.example.com'] },
  };
}

function validInspection() {
  return {
    valid: true,
    schema_version: '1.0.0',
    diagnostics: [],
    source_digest: 'sha256:source',
    semantic_digest: 'sha256:semantic',
    resource_snapshot: { schema_version: '1', digest: SNAPSHOT_DIGEST, complete: true },
  };
}

function allowDefaultRisk() {
  return diagnostic({
    code: 'default_action_allow',
    severity: 'risk',
    pointer: '/default_action',
    message: 'Requests that no rule or route matches are allowed.',
    remediation: 'Set default_action to deny.',
    blocks: { simulation: false, tests: false, publication: false, evidence: false },
  });
}

function diagnostic(overrides: Record<string, unknown> = {}) {
  return {
    code: 'test_code',
    severity: 'error',
    pointer: '/rules/0',
    message: 'Problem.',
    remediation: 'Fix it.',
    blocks: { simulation: true, tests: true, publication: true, evidence: true },
    ...overrides,
  };
}

function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function renderStudio(gateway: ReturnType<typeof fakeGateway>, entry = '/policy/studio') {
  vi.stubGlobal('fetch', gateway.fetch);
  render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path="/policy/studio" element={<PolicyStudioView />} />
        <Route path="/rules" element={<p>Rulebase page</p>} />
      </Routes>
    </MemoryRouter>,
  );
}

// The whole admin shell, which replaces every view when the session ends.
function renderShell(gateway: ReturnType<typeof fakeGateway>) {
  vi.stubGlobal('fetch', gateway.fetch);
  render(
    <StrictMode>
      <MemoryRouter initialEntries={['/policy/studio']}>
        <AdminShell />
      </MemoryRouter>
    </StrictMode>,
  );
}

async function endSessionOnSave(gateway: ReturnType<typeof fakeGateway>) {
  gateway.answerNext('PATCH', jsonResponse(401, { error: 'unauthorized' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
  await screen.findByRole('heading', { name: 'Admin session expired' }, WAIT);
}

async function openDraft() {
  fireEvent.click(
    await screen.findByRole('button', { name: `Open draft ${DRAFT_ID}` }, WAIT),
  );
  await screen.findByRole('tablist', { name: 'Policy sections' }, WAIT);
}

// Lets ten seconds of timers fire after a refusal is shown, so a resend the
// Studio scheduled on a timer would reach the request count. Needs fake timers
// installed before the request is sent.
async function letTimersRun() {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(10_000);
  });
}

// Save an edit to the open draft and confirm its publication, which the
// gateway answers with `answer`.
async function publishRefusedWith(gateway: ReturnType<typeof fakeGateway>, answer: Response) {
  await openDraft();
  fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'next' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
  await screen.findByText('Revision 2 saved. The live policy is unchanged.', undefined, WAIT);
  const publish = screen.getByRole('button', { name: 'Publish draft' }) as HTMLButtonElement;
  await waitFor(() => expect(publish.disabled).toBe(false), WAIT);
  fireEvent.click(publish);
  gateway.publishRefusal = answer;
  fireEvent.click(screen.getByRole('button', { name: 'Confirm publish' }));
}
