import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { PolicyDocument, PolicyRule } from '../lib/policy';
import { RULE_PREVIEW_DEBOUNCE_MS, RuleEditor, refusedSamples } from './RuleEditor';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('RuleEditor', () => {
  it('shows multiple roles as alternatives, grouped before other constraints', async () => {
    vi.stubGlobal('fetch', policyBackedFetch(policyFixture(), 'W/"policy-1"'));
    renderRuleEditor();
    await screen.findByLabelText('Path pattern');
    for (const role of ['support', 'admin']) {
      fireEvent.change(screen.getByLabelText('Role constraints'), { target: { value: role } });
      fireEvent.click(screen.getByRole('button', { name: 'Add role' }));
    }
    expect(JSON.parse(screen.getByLabelText('Rule JSON').textContent ?? '').principal.roles)
      .toEqual(['support', 'admin']);
    expect(screen.getByLabelText('Deprecated policy expression').textContent).toContain('(principal.roles contains "support" OR principal.roles contains "admin")');
  });

  it('labels the browser pseudo-expression as deprecated and display-only', async () => {
    vi.stubGlobal('fetch', policyBackedFetch(policyFixture(), 'W/"policy-1"'));
    renderRuleEditor();
    await screen.findByLabelText('Path pattern');

    expect(screen.queryByLabelText('Policy expression')).toBeNull();
    const deprecated = screen.getByText('Deprecated policy expression');
    expect(deprecated.tagName).toBe('SUMMARY');
    const details = deprecated.closest('details');
    expect(details?.open).toBe(false);
    expect(details?.textContent).toContain('the gateway never parses it');
  });

  it('warns when changing letter case gets past the deny rule being written', async () => {
    vi.stubGlobal('fetch', policyBackedFetch(
      { ...policyFixture(), default_action: 'allow', rules: [] }, 'W/"policy-1"'));
    renderRuleEditor();
    const pathInput = await screen.findByLabelText('Path pattern');
    expect(screen.queryByRole('note')).toBeNull();
    fireEvent.change(pathInput, { target: { value: '/internal/reports' } });
    expect(screen.getByRole('note').textContent).toContain(
      '/internal/reports is denied but /internal/Reports is not');
    fireEvent.click(screen.getByRole('radio', { name: /Allow/ }));
    expect(screen.queryByRole('note')).toBeNull();
  });

  it('warns about a path that is not in the spelling the gateway matches, and offers that spelling', async () => {
    vi.stubGlobal('fetch', policyBackedFetch(policyFixture(), 'W/"policy-1"'));
    renderRuleEditor();
    const pathInput = (await screen.findByLabelText('Path pattern')) as HTMLInputElement;
    fireEvent.change(pathInput, { target: { value: '/files/ada%40example.com' } });
    const notes = () => screen.queryAllByRole('note').map((note) => note.textContent ?? '');
    expect(notes().some((text) => text.includes('not in the spelling the gateway matches'))).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Use /files/ada@example.com' }));
    expect(pathInput.value).toBe('/files/ada@example.com');
    expect(notes().some((text) => text.includes('not in the spelling'))).toBe(false);

    fireEvent.change(pathInput, { target: { value: '/files/a%2Fb' } });
    expect(notes().some((text) => text.includes('No request can match this path'))).toBe(true);
  });

  it('lets a deny rule ignore upper and lower case, and only a deny rule', async () => {
    const fetchMock = policyBackedFetch(
      { ...policyFixture(), default_action: 'allow', rules: [] }, 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);
    renderRuleEditor();
    fireEvent.change(await screen.findByLabelText('Path pattern'), { target: { value: '/internal/reports' } });
    expect(screen.getByRole('note').textContent).toContain('Ignore upper and lower case');

    const ignoreCase = screen.getByRole('checkbox', { name: /Ignore upper and lower case/ }) as HTMLInputElement;
    fireEvent.click(ignoreCase);
    // The rule now denies every spelling, so there is no gap left to warn about.
    expect(screen.queryByRole('note')).toBeNull();

    // An allow rule cannot ignore case: the box is off and locked, and comes back with deny.
    fireEvent.click(screen.getByRole('radio', { name: /Allow/ }));
    expect(ignoreCase.disabled).toBe(true);
    expect(ignoreCase.checked).toBe(false);
    fireEvent.click(screen.getByRole('radio', { name: /Deny/ }));
    expect(ignoreCase.checked).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
    expect(screen.getByRole('alertdialog').textContent).toContain('in any upper or lower case');
    fireEvent.click(screen.getByRole('button', { name: 'Confirm and publish' }));
    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    const [, init] = fetchMock.mock.calls.find(
      ([input, request]) => String(input).endsWith('/policy/rules') && request?.method === 'POST',
    )!;
    expect(JSON.parse(String(init?.body))).toMatchObject({
      path: '/internal/reports', action: 'deny', case_insensitive: true,
    });
  });

  it('saves a name, a reason and an owner on a policy v1 rule', async () => {
    const fetchMock = policyBackedFetch(
      { ...policyFixture(), schema_version: '1.0.0', default_action: 'allow', rules: [] }, 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);
    renderRuleEditor();
    fireEvent.change(await screen.findByLabelText('Path pattern'), { target: { value: '/internal/reports' } });
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Block internal reports' } });
    fireEvent.change(screen.getByLabelText('Why it exists'), { target: { value: 'March access\n  review\t' } });
    fireEvent.change(screen.getByLabelText('Owner'), { target: { value: 'platform' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm and publish' }));
    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    const [, init] = fetchMock.mock.calls.find(
      ([input, request]) => String(input).endsWith('/policy/rules') && request?.method === 'POST',
    )!;
    expect(JSON.parse(String(init?.body)).metadata).toEqual({
      name: 'Block internal reports', description: 'March access review', owner: 'platform',
    });
  });

  it('offers conversion in place of the name fields on a 0.x policy', async () => {
    vi.stubGlobal('fetch', policyBackedFetch({ ...policyFixture(), rules: [] }, 'W/"policy-1"'));
    renderRuleEditor();
    await screen.findByLabelText('Path pattern');
    expect(screen.queryByLabelText('Name')).toBeNull();
    expect(screen.getByRole('link', { name: 'Convert it in Policy Studio' })).toBeTruthy();
  });

  it('starts from the unchanged blank form when no prefill params are present', async () => {
    vi.stubGlobal('fetch', policyBackedFetch(policyFixture(), 'W/"policy-1"'));

    renderRuleEditor();

    const pathInput = (await screen.findByLabelText(
      'Path pattern',
    )) as HTMLInputElement;
    expect(pathInput.value).toBe('');
    expect((screen.getByLabelText('Any method') as HTMLInputElement).checked).toBe(
      true,
    );
    expect((screen.getByLabelText('GET') as HTMLInputElement).checked).toBe(
      false,
    );
    expect(screen.getByText('Any role')).toBeTruthy();
    expect(screen.getByText('Any issuer')).toBeTruthy();
    expect(screen.getByText('Any principal ID')).toBeTruthy();
    expect(
      (screen.getByLabelText('Bearer token') as HTMLInputElement).checked,
    ).toBe(false);
    expect(
      (screen.getByLabelText('Session cookie') as HTMLInputElement).checked,
    ).toBe(false);
    expect(
      (screen.getByLabelText('Service token') as HTMLInputElement).checked,
    ).toBe(false);
    expect(
      (screen.getByRole('radio', { name: /Deny/ }) as HTMLInputElement).checked,
    ).toBe(true);
  });

  it('applies each valid prefill query param to a new rule form', async () => {
    vi.stubGlobal('fetch', policyBackedFetch(policyFixture(), 'W/"policy-1"'));

    renderRuleEditor(
      '/policy/rules/editor?prefill_method=post&prefill_path=%2Fapi%2Freports%2F%7Bid%7D&prefill_role=support&prefill_issuer=https%3A%2F%2Fidp.example%2F&prefill_auth_method=session_cookie&prefill_principal_id=user-123&prefill_action=shadow',
    );

    expect(await screen.findByDisplayValue('/api/reports/{id}')).toBeTruthy();
    expect((screen.getByLabelText('POST') as HTMLInputElement).checked).toBe(
      true,
    );
    expect(
      screen.getByLabelText('Role constraints selected values').textContent,
    ).toContain('support');
    expect(
      screen.getByLabelText('Issuers selected values').textContent,
    ).toContain('https://idp.example/');
    expect(
      (screen.getByLabelText('Session cookie') as HTMLInputElement).checked,
    ).toBe(true);
    expect(
      screen.getByLabelText('Principal IDs selected values').textContent,
    ).toContain('user-123');
    expect(
      (screen.getByRole('radio', { name: /Shadow/ }) as HTMLInputElement).checked,
    ).toBe(true);
    expect(
      screen.getByLabelText('Rule summary').textContent,
    ).toContain(
      'Log-only POST requests to /api/reports/{id} for role support, issuer https://idp.example/, auth method session cookie, and principal user-123.',
    );
    // The rule JSON is the policy document's own structure, members sorted.
    expect(screen.getByLabelText('Rule JSON').textContent).toBe(
      JSON.stringify(
        {
          action: 'shadow',
          methods: ['POST'],
          path: '/api/reports/{id}',
          principal: {
            auth_methods: ['session_cookie'],
            issuers: ['https://idp.example/'],
            principal_ids: ['user-123'],
            roles: ['support'],
          },
        },
        null,
        2,
      ),
    );
  });

  it('saves a contextless dispatch binding from traffic prefill', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor(
      '/policy/rules/editor?prefill_method=GET&prefill_path=%2Flocal%2F%7Bid%7D&prefill_dispatch_kind=contextless',
    );

    expect(await screen.findByDisplayValue('/local/{id}')).toBeTruthy();
    expect(JSON.parse(screen.getByLabelText('Rule JSON').textContent ?? '').dispatch)
      .toEqual({ kind: 'contextless' });
    clickSave();
    expect(await screen.findByText('Rule saved.')).toBeTruthy();

    const createCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input).endsWith('/policy/rules') && init?.method === 'POST',
    );
    expect(JSON.parse(String(createCall?.[1]?.body)).dispatch).toEqual({
      kind: 'contextless',
    });
  });

  it('publishes nothing until the summary of the rule is confirmed', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);
    const created = () => fetchMock.mock.calls.filter(
      ([input, init]) => String(input).endsWith('/policy/rules') && init?.method === 'POST',
    );

    renderRuleEditor(
      '/policy/rules/editor?prefill_method=GET&prefill_path=%2Flocal%2F%7Bid%7D&prefill_dispatch_kind=contextless',
    );
    expect(await screen.findByDisplayValue('/local/{id}')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
    expect(screen.getByRole('alertdialog', { name: 'Publish this rule?' })).toBeTruthy();
    expect(created()).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(created()).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm and publish' }));
    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    expect(created()).toHaveLength(1);
  });

  it('saves a legacy dispatch binding from traffic prefill', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor(
      '/policy/rules/editor?prefill_method=GET&prefill_path=%2Flegacy%2F%7Bid%7D&prefill_dispatch_kind=legacy&prefill_upstream_origin=https%3A%2F%2Flegacy.internal',
    );

    expect(await screen.findByDisplayValue('/legacy/{id}')).toBeTruthy();
    expect(JSON.parse(screen.getByLabelText('Rule JSON').textContent ?? '').dispatch)
      .toEqual({ kind: 'legacy', upstream_origin: 'https://legacy.internal' });
    clickSave();
    expect(await screen.findByText('Rule saved.')).toBeTruthy();

    const createCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input).endsWith('/policy/rules') && init?.method === 'POST',
    );
    expect(JSON.parse(String(createCall?.[1]?.body)).dispatch).toEqual({
      kind: 'legacy',
      upstream_origin: 'https://legacy.internal',
    });
  });

  it('applies a principal deny shortcut to a new rule form', async () => {
    vi.stubGlobal('fetch', policyBackedFetch(policyFixture(), 'W/"policy-1"'));

    renderRuleEditor(
      '/policy/rules/editor?prefill_principal_id=alice%2Fprod%40example.test&prefill_action=deny&prefill_path=%2F**',
    );

    expect(await screen.findByDisplayValue('/**')).toBeTruthy();
    expect((screen.getByLabelText('Any method') as HTMLInputElement).checked).toBe(
      true,
    );
    expect(
      screen.getByLabelText('Principal IDs selected values').textContent,
    ).toContain('alice/prod@example.test');
    expect(
      (screen.getByRole('radio', { name: /Deny/ }) as HTMLInputElement).checked,
    ).toBe(true);
  });

  it('saves a tool-name prefilled rule without HTTP method or path matchers', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor(
      '/policy/rules/editor?prefill_tool_name=reports.export&prefill_role=support&prefill_action=deny',
    );

    expect(await screen.findByDisplayValue('reports.export')).toBeTruthy();
    expect(screen.getByText('Historical preview unavailable')).toBeTruthy();
    vi.useFakeTimers();
    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    expect(previewRequests(fetchMock)).toHaveLength(0);
    vi.useRealTimers();
    expect(
      (screen.getByLabelText('MCP tool') as HTMLInputElement).checked,
    ).toBe(true);
    expect(screen.queryByLabelText('Path pattern')).toBeNull();
    expect(
      screen.getByLabelText('Role constraints selected values').textContent,
    ).toContain('support');

    clickSave();

    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    const createCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input).endsWith('/policy/rules') && init?.method === 'POST',
    );
    expect(createCall).toBeTruthy();
    expect(JSON.parse(String(createCall?.[1]?.body))).toEqual({
      methods: [],
      tool_name: 'reports.export',
      principal: {
        roles: ['support'],
        issuers: [],
        auth_methods: [],
        principal_ids: [],
      },
      action: 'deny',
    });
  });

  it('turns an MCP tool observation into a tool-name rule, which is the only kind that blocks a tool call', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);

    // What Live tail and Signals send for the event `MCP /mcp/tools/<name>`.
    renderRuleEditor(
      '/policy/rules/editor?prefill_method=MCP&prefill_path=%2Fmcp%2Ftools%2Ftickets%3Aget_issue&prefill_principal_id=claude-desktop-bob&prefill_action=deny',
    );

    expect(await screen.findByDisplayValue('tickets:get_issue')).toBeTruthy();
    expect(
      (screen.getByLabelText('MCP tool') as HTMLInputElement).checked,
    ).toBe(true);
    expect(screen.queryByLabelText('Path pattern')).toBeNull();

    clickSave();

    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    const createCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input).endsWith('/policy/rules') && init?.method === 'POST',
    );
    expect(JSON.parse(String(createCall?.[1]?.body))).toEqual({
      methods: [],
      tool_name: 'tickets:get_issue',
      principal: {
        roles: [],
        issuers: [],
        auth_methods: [],
        principal_ids: ['claude-desktop-bob'],
      },
      action: 'deny',
    });
  });

  it('refuses to save an HTTP path rule whose method is the MCP observation label', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);

    // Not a tool observation path, so it stays a path rule and keeps the label.
    renderRuleEditor(
      '/policy/rules/editor?prefill_method=MCP&prefill_path=%2Fmcp%2Ftools%2Fa%2Fb&prefill_action=deny',
    );

    expect(await screen.findByDisplayValue('/mcp/tools/a/b')).toBeTruthy();
    clickSave();

    expect(await screen.findByText(/MCP is not an HTTP method/)).toBeTruthy();
    expect(
      fetchMock.mock.calls.some(
        ([input, init]) =>
          String(input).endsWith('/policy/rules') && init?.method === 'POST',
      ),
    ).toBe(false);
  });

  it('ignores invalid prefill auth method and action values', async () => {
    vi.stubGlobal('fetch', policyBackedFetch(policyFixture(), 'W/"policy-1"'));

    renderRuleEditor(
      '/policy/rules/editor?prefill_path=%2Fapi%2Fusers&prefill_auth_method=api_key&prefill_action=block',
    );

    expect(await screen.findByDisplayValue('/api/users')).toBeTruthy();
    expect(
      (screen.getByLabelText('Bearer token') as HTMLInputElement).checked,
    ).toBe(false);
    expect(
      (screen.getByLabelText('Session cookie') as HTMLInputElement).checked,
    ).toBe(false);
    expect(
      (screen.getByRole('radio', { name: /Deny/ }) as HTMLInputElement).checked,
    ).toBe(true);
  });

  it('ignores prefill params when rule_id is present', async () => {
    const existingRule: PolicyRule = {
      id: 'support-read',
      methods: ['GET'],
      path: '/existing/{id}',
      dispatch: {
        kind: 'legacy',
        upstream_origin: 'https://api.example.test',
      },
      principal: {
        roles: ['support'],
        issuers: [],
        auth_methods: ['bearer_token'],
        principal_ids: ['existing-user'],
      },
      action: 'allow',
    };
    vi.stubGlobal(
      'fetch',
      policyBackedFetch(policyFixture({ rules: [existingRule] }), 'W/"policy-1"'),
    );

    renderRuleEditor(
      '/policy/rules/editor?rule_id=support-read&prefill_method=POST&prefill_path=%2Fprefill&prefill_role=prefill-role&prefill_auth_method=session_cookie&prefill_principal_id=prefill-user&prefill_action=shadow',
    );

    expect(await screen.findByDisplayValue('/existing/{id}')).toBeTruthy();
    expect((screen.getByLabelText('GET') as HTMLInputElement).checked).toBe(
      true,
    );
    expect((screen.getByLabelText('POST') as HTMLInputElement).checked).toBe(
      false,
    );
    expect(
      screen.getByLabelText('Role constraints selected values').textContent,
    ).toContain('support');
    expect(
      screen.getByLabelText('Role constraints selected values').textContent,
    ).not.toContain('prefill-role');
    expect(
      (screen.getByLabelText('Bearer token') as HTMLInputElement).checked,
    ).toBe(true);
    expect(
      screen.getByLabelText('Principal IDs selected values').textContent,
    ).toContain('existing-user');
    expect(
      (screen.getByRole('radio', { name: /Allow/ }) as HTMLInputElement).checked,
    ).toBe(true);
    expect(
      (screen.getByRole('radio', { name: 'MCP tool' }) as HTMLInputElement)
        .disabled,
    ).toBe(true);
    expect(JSON.parse(screen.getByLabelText('Rule JSON').textContent ?? '').dispatch)
      .toEqual({ kind: 'legacy', upstream_origin: 'https://api.example.test' });
  });

  it('asks before leaving after a chip button removed a constraint', async () => {
    const existingRule: PolicyRule = {
      id: 'support-read',
      methods: ['GET'],
      path: '/existing',
      principal: { roles: ['support'] },
      action: 'allow',
    };
    vi.stubGlobal(
      'fetch',
      policyBackedFetch(policyFixture({ rules: [existingRule] }), 'W/"policy-1"'),
    );
    renderRuleEditor('/policy/rules/editor?rule_id=support-read');
    await screen.findByDisplayValue('/existing');
    const unload = () => !window.dispatchEvent(new Event('beforeunload', { cancelable: true }));
    expect(unload()).toBe(false);

    fireEvent.click(screen.getByRole('button', { name: 'Remove support' }));

    expect(unload()).toBe(true);
  });

  it('validates path patterns before submitting', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"');
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    expect(await screen.findByLabelText('Path pattern')).toBeTruthy();

    clickSave();

    expect(await screen.findByText('Path pattern is required.')).toBeTruthy();
    expect(
      fetchMock.mock.calls.some(
        ([input, init]) =>
          String(input).endsWith('/policy/rules') && init?.method === 'POST',
      ),
    ).toBe(false);

    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/api/{bad-name}' },
    });
    clickSave();

    expect(
      (
        await screen.findAllByText(
          'Capture names must start with a letter or underscore and contain only ASCII letters, digits, and underscores.',
        )
      ).length,
    ).toBeGreaterThan(0);
  });

  it('counts the past matches a shadow rule would have let through', () => {
    expect(
      refusedSamples([
        previewSample({ event_id: 'a', status: 403 }),
        previewSample({ event_id: 'b', status: 200, policy_decision: 'deny' }),
        previewSample({ event_id: 'c', status: 200, policy_decision: 'allow' }),
        previewSample({ event_id: 'd', status: null }),
      ]),
    ).toBe(2);
  });

  it('debounces preview requests and sends the candidate rule shape', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      preview: {
        match_count: 2,
        scanned_event_count: 9,
        scan_truncated: false,
        complete: true,
        sample_strategy: 'newest_matches',
        samples: [
          previewSample({
            event_id: 'evt-1',
            method: 'GET',
            path: '/api/users/123',
            status: 200,
            actor: {
              user_id: 'user-123',
              auth_mode: 'bearer_token',
              roles: ['support'],
            },
          }),
        ],
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    vi.useFakeTimers();
    fillPreviewCandidate();

    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS - 1);
    expect(previewRequests(fetchMock)).toHaveLength(0);

    await advanceTimersByTime(1);

    expect(previewRequests(fetchMock)).toHaveLength(1);
    vi.useRealTimers();
    const body = JSON.parse(
      String(previewRequests(fetchMock)[0][1]?.body),
    ) as Record<string, unknown>;

    expect(body).toMatchObject({
      rule: {
        methods: ['GET'],
        path: '/api/users/{id}',
        principal: {
          roles: ['support'],
          issuers: [],
          auth_methods: ['bearer_token'],
          principal_ids: ['user-123'],
        },
        action: 'shadow',
      },
      sample_limit: 5,
    });
    expect(typeof body.from).toBe('string');
    expect(typeof body.to).toBe('string');
    expect(await screen.findByText('2')).toBeTruthy();
    // A shadow rule changes no answer, and the form says so before it is saved.
    expect(screen.getByText('A shadow rule only records.')).toBeTruthy();
    expect(screen.queryByText(/under Historical matches w(as|ere) refused/)).toBeNull();
    expect(
      screen.getByText((_, node) =>
        Boolean(
          node instanceof HTMLElement &&
            node.classList.contains('body-copy') &&
          node?.textContent?.includes(
            'This rule would have matched 2 requests in the last 24 hours.',
          ),
        ),
      ),
    ).toBeTruthy();
    expect(screen.getByText('/api/users/123')).toBeTruthy();
  });

  it('presents a truncated preview count as a lower bound', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      preview: {
        ...previewResponseFixture(3, '/api/users/123'),
        scanned_event_count: 900,
        scan_truncated: true,
        complete: false,
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    vi.useFakeTimers();
    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/api/users/{id}' },
    });
    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    vi.useRealTimers();

    expect(await screen.findByText('Scan truncated')).toBeTruthy();
    expect(
      screen.getByText((_, node) =>
        Boolean(
          node instanceof HTMLElement &&
            node.classList.contains('body-copy') &&
            node.textContent ===
              "This rule would have matched at least 3 requests in the last 24 hours; the scan stopped after the newest 900 observations that passed the rule's method and path pre-filter.",
        ),
      ),
    ).toBeTruthy();
  });

  it('presents unevaluated observations as a lower bound with their reasons', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      preview: {
        ...previewResponseFixture(3, '/api/users/123'),
        unevaluated_event_count: 2,
        unevaluated_reasons: { missing_dispatch_fact: 2 },
        scan_truncated: false,
        complete: false,
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    vi.useFakeTimers();
    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/api/users/{id}' },
    });
    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    vi.useRealTimers();

    expect(await screen.findByText('2 not evaluated')).toBeTruthy();
    expect(screen.queryByText('Scan truncated')).toBeNull();
    expect(
      screen.getByText((_, node) =>
        Boolean(
          node instanceof HTMLElement &&
            node.classList.contains('body-copy') &&
            node.textContent ===
              'This rule would have matched at least 3 requests in the last 24 hours. 2 of the 25 scanned observations could not be evaluated against it: 2 recorded without routing classification.',
        ),
      ),
    ).toBeTruthy();
  });

  it('presents a preview over a window with no observations as its own state, not zero matches', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      preview: {
        match_count: 0,
        scanned_event_count: 0,
        scan_truncated: false,
        complete: true,
        sample_strategy: 'newest_matches',
        samples: [],
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    vi.useFakeTimers();
    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/api/users/{id}' },
    });
    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    vi.useRealTimers();

    const notice = await screen.findByText('No observations in window');
    expect(notice.closest('[role="status"]')).toBeTruthy();
    expect(
      screen.getByText(
        "No requests recorded in the last 24 hours passed this rule's method and path pre-filter, so the preview had nothing to evaluate. That is not evidence the rule would match nothing.",
      ),
    ).toBeTruthy();
    expect(screen.getByText('0 scanned')).toBeTruthy();
    expect(screen.queryByText(/would have matched/)).toBeNull();
    expect(screen.queryByText('Matched requests')).toBeNull();
    expect(screen.queryByText('No matched request samples returned.')).toBeNull();
  });

  it('presents a complete preview count without a truncation notice', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      preview: {
        ...previewResponseFixture(0, '/api/users/123'),
        samples: [],
        scan_truncated: false,
        complete: true,
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    vi.useFakeTimers();
    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/api/users/{id}' },
    });
    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    vi.useRealTimers();

    expect(
      await screen.findByText('No matched request samples returned.'),
    ).toBeTruthy();
    expect(screen.queryByText('Scan truncated')).toBeNull();
    expect(
      screen.getByText((_, node) =>
        Boolean(
          node instanceof HTMLElement &&
            node.classList.contains('body-copy') &&
            node.textContent ===
              'This rule would have matched 0 requests in the last 24 hours.',
        ),
      ),
    ).toBeTruthy();
  });

  it('keeps the newest preview when an older preview resolves last', async () => {
    const previewCalls: Deferred<Response>[] = [];
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      previewResponse: () => {
        const deferred = createDeferred<Response>();
        previewCalls.push(deferred);
        return deferred.promise;
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    vi.useFakeTimers();

    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/api/slow/{id}' },
    });
    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    expect(previewCalls).toHaveLength(1);

    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/api/fast/{id}' },
    });
    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    expect(previewCalls).toHaveLength(2);
    vi.useRealTimers();

    await act(async () => {
      previewCalls[1].resolve(
        jsonResponse(200, previewResponseFixture(8, '/api/fast/123')),
      );
    });
    expect(await screen.findByText('/api/fast/123')).toBeTruthy();
    expect(screen.getByText('8')).toBeTruthy();

    await act(async () => {
      previewCalls[0].resolve(
        jsonResponse(200, previewResponseFixture(1, '/api/slow/123')),
      );
    });

    expect(screen.getByText('/api/fast/123')).toBeTruthy();
    expect(screen.getByText('8')).toBeTruthy();
    expect(screen.queryByText('/api/slow/123')).toBeNull();
    expect(screen.queryByText('1')).toBeNull();
  });

  it('says up front that a read-only session cannot save', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(jsonResponse(200, { rules: [] }, { ETag: '"policy-1"' }))));
    render(<MemoryRouter><RuleEditor /></MemoryRouter>);
    expect(await screen.findByText('Policy write permission required')).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Save rule' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('updates the created rule on a second save using its returned ID and ETag', async () => {
    const baseFetch = policyBackedFetch(policyFixture(), '"policy-1"');
    const fetcher = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/policy/rules/rule-generated-1') && init?.method === 'PATCH') {
        return Promise.resolve(jsonResponse(200, {id: 'rule-generated-1', action: 'allow'}, {ETag: '"policy-3"'}));
      }
      return baseFetch(input, init);
    });
    vi.stubGlobal('fetch', fetcher);
    renderRuleEditor();
    const path = await screen.findByLabelText('Path pattern');
    fireEvent.change(path, {target: {value: '/orders/**'}});
    clickSave();
    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Path pattern'), {target: {value: '/orders/{id}'}});
    clickSave();
    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    expect(await screen.findByRole('heading', {name: 'Edit policy rule'})).toBeTruthy();
    const creates = fetcher.mock.calls.filter(([input, init]) => String(input).endsWith('/policy/rules') && init?.method === 'POST');
    const patches = fetcher.mock.calls.filter(([, init]) => init?.method === 'PATCH');
    expect(creates).toHaveLength(1);
    expect(patches).toHaveLength(1);
    expect(new Headers(patches[0][1]?.headers).get('If-Match')).toBe('W/"policy-2"');
    expect(JSON.parse(String(patches[0][1]?.body)).path).toBe('/orders/{id}');
  });

  it('creates a rule with the current policy ETag', async () => {
    const createdRule: PolicyRule = {
      id: 'rule-generated-1',
      methods: [],
      path: '/reports/**',
      principal: {
        roles: [],
        issuers: [],
        auth_methods: [],
        principal_ids: [],
      },
      action: 'deny',
    };
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      createRule: createdRule,
      mutationEtag: 'W/"policy-2"',
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/reports/**' },
    });
    clickSave();

    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    const createCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input).endsWith('/policy/rules') && init?.method === 'POST',
    );
    expect(createCall).toBeTruthy();
    expect(headerValue(createCall?.[1]?.headers, 'If-Match')).toBe('W/"policy-1"');
    expect(JSON.parse(String(createCall?.[1]?.body))).toEqual({
      methods: [],
      path: '/reports/**',
      principal: {
        roles: [],
        issuers: [],
        auth_methods: [],
        principal_ids: [],
      },
      action: 'deny',
    });
  });

  it('preserves a conditioned rule on PATCH and never previews its broader HTTP matcher', async () => {
    const existingRule: PolicyRule = {
      id: 'support-read',
      conditions: { all: [{ source_network: { cidrs: ['192.0.2.0/24'] } }] },
      methods: ['GET'],
      path: '/api/users/{id}',
      principal: {
        roles: ['support'],
        issuers: [],
        auth_methods: ['bearer_token'],
        principal_ids: [],
      },
      action: 'allow',
    };
    const fetchMock = policyBackedFetch(
      policyFixture({ rules: [existingRule] }),
      'W/"policy-1"',
      {
        patchRule: {
          ...existingRule,
          action: 'shadow',
        },
        mutationEtag: 'W/"policy-2"',
      },
    );
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor('/policy/rules/editor?rule_id=support-read');

    expect(await screen.findByDisplayValue('/api/users/{id}')).toBeTruthy();
    expect(screen.getByLabelText('Rule summary').textContent).toContain('additional policy condition');
    expect(JSON.parse(screen.getByLabelText('Rule JSON').textContent ?? '').conditions)
      .toEqual({ all: [{ source_network: { cidrs: ['192.0.2.0/24'] } }] });
    expect(screen.getByLabelText('Deprecated policy expression').textContent).toContain('Review the complete rule');
    expect(screen.getByRole('link', { name: /Review this condition/ }).getAttribute('href'))
      .toBe('/policy/studio?rule_id=support-read');
    expect(screen.getByText('Historical preview unavailable')).toBeTruthy();
    vi.useFakeTimers();
    fireEvent.click(screen.getByRole('radio', { name: /Shadow/ }));
    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    expect(previewRequests(fetchMock)).toHaveLength(0);
    vi.useRealTimers();
    clickSave();

    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    const patchCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input).endsWith('/policy/rules/support-read') &&
        init?.method === 'PATCH',
    );
    expect(patchCall).toBeTruthy();
    expect(headerValue(patchCall?.[1]?.headers, 'If-Match')).toBe('W/"policy-1"');
    expect(JSON.parse(String(patchCall?.[1]?.body))).toEqual({
      methods: ['GET'],
      path: '/api/users/{id}',
      tool_name: null,
      case_insensitive: false,
      principal: {
        roles: ['support'],
        issuers: [],
        auth_methods: ['bearer_token'],
        principal_ids: [],
      },
      action: 'shadow',
    });
  });

  it('clears the old path matcher when editing an existing rule into a tool rule', async () => {
    const existingRule: PolicyRule = {
      id: 'support-read',
      methods: ['GET'],
      path: '/api/users/{id}',
      principal: {
        roles: ['support'],
        issuers: [],
        auth_methods: ['bearer_token'],
        principal_ids: [],
      },
      action: 'allow',
    };
    const fetchMock = policyBackedFetch(
      policyFixture({ rules: [existingRule] }),
      'W/"policy-1"',
      {
        patchRule: {
          id: 'support-read',
          methods: [],
          tool_name: 'reports.export',
          principal: existingRule.principal,
          action: 'deny',
        },
      },
    );
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor('/policy/rules/editor?rule_id=support-read');

    expect(await screen.findByDisplayValue('/api/users/{id}')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('MCP tool'));
    fireEvent.change(screen.getByLabelText('Tool name'), {
      target: { value: 'reports.export' },
    });
    fireEvent.click(screen.getByRole('radio', { name: /Deny/ }));
    clickSave();

    expect(await screen.findByText('Rule saved.')).toBeTruthy();
    const patchCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input).endsWith('/policy/rules/support-read') &&
        init?.method === 'PATCH',
    );
    expect(patchCall).toBeTruthy();
    expect(JSON.parse(String(patchCall?.[1]?.body))).toEqual({
      methods: [],
      path: null,
      case_insensitive: false,
      tool_name: 'reports.export',
      principal: {
        roles: ['support'],
        issuers: [],
        auth_methods: ['bearer_token'],
        principal_ids: [],
      },
      action: 'deny',
    });
  });

  it('warns when an allow rule names a role the tool itself leaves out', async () => {
    const rule: PolicyRule = {
      id: 'support-export',
      methods: [],
      tool_name: 'reports.export',
      principal: { roles: ['support'], issuers: [], auth_methods: [], principal_ids: [] },
      action: 'allow',
    };
    vi.stubGlobal(
      'fetch',
      policyBackedFetch(
        policyFixture({
          rules: [rule],
          tools: { 'reports.export': { enabled: true, allowed_roles: ['admin'] } },
        } as Partial<PolicyDocument>),
        'W/"policy-1"',
      ),
    );

    renderRuleEditor('/policy/rules/editor?rule_id=support-export');

    expect(
      await screen.findByText('This rule will not let support call reports.export.'),
    ).toBeTruthy();
    expect(screen.getByText(/lists who may call it \(admin\)/)).toBeTruthy();
  });

  it('surfaces ETag conflicts as a policy refresh message', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      createStatus: 412,
      createBody: {
        error: 'If-Match does not match the current policy ETag',
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/admin/**' },
    });
    clickSave();

    expect(
      await screen.findByText(
        'Policy changed while you were editing. Refresh the rule editor and retry with the latest policy.',
      ),
    ).toBeTruthy();
  });

  it('shows the reason the gateway gave for refusing a rule', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      createStatus: 400,
      createBody: {
        valid: false,
        errors: ['the principal making this change could not replace the policy after it'],
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    fireEvent.change(screen.getByLabelText('Path pattern'), { target: { value: '/**' } });
    clickSave();

    expect(await screen.findByText('The gateway refused this rule')).toBeTruthy();
    expect(
      screen.getByText('the principal making this change could not replace the policy after it'),
    ).toBeTruthy();
  });

  it('says a rule held for a second person is waiting, not that the save failed', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      createStatus: 409,
      createBody: {
        error: 'policy_approval_required',
        approval: { approval_id: `pa_${'a'.repeat(32)}`, state: 'pending' },
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    fireEvent.change(screen.getByLabelText('Path pattern'), { target: { value: '/admin/**' } });
    clickSave();

    expect(await screen.findByText(/this rule was sent for approval/)).toBeTruthy();
    expect(screen.queryByText('Rule save failed')).toBeNull();
  });

  it('treats audit-unavailable preview responses as non-fatal', async () => {
    const fetchMock = policyBackedFetch(policyFixture(), 'W/"policy-1"', {
      previewStatus: 503,
      previewBody: {
        error: 'policy rule preview requires AUDIT_SQLITE_PATH to be configured',
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderRuleEditor();

    await screen.findByLabelText('Path pattern');
    vi.useFakeTimers();
    fireEvent.change(screen.getByLabelText('Path pattern'), {
      target: { value: '/api/**' },
    });

    await advanceTimersByTime(RULE_PREVIEW_DEBOUNCE_MS);
    vi.useRealTimers();

    expect(await screen.findByText('Live preview unavailable')).toBeTruthy();
    expect(
      screen.getByText(
        'Preview requires AUDIT_SQLITE_PATH to be configured. You can still save the rule.',
      ),
    ).toBeTruthy();
    expect(
      (screen.getByRole('button', { name: 'Save rule' }) as HTMLButtonElement)
        .disabled,
    ).toBe(false);
  });
});

function fillPreviewCandidate() {
  fireEvent.click(screen.getByLabelText('GET'));
  fireEvent.change(screen.getByLabelText('Path pattern'), {
    target: { value: '/api/users/{id}' },
  });
  fireEvent.change(screen.getByLabelText('Role constraints'), {
    target: { value: 'support' },
  });
  fireEvent.click(screen.getByRole('button', { name: 'Add role' }));
  fireEvent.click(screen.getByLabelText('Bearer token'));
  fireEvent.change(screen.getByLabelText('Principal IDs'), {
    target: { value: 'user-123' },
  });
  fireEvent.click(screen.getByRole('button', { name: 'Add principal ID' }));
  fireEvent.click(screen.getByRole('radio', { name: /Shadow/ }));
}

function renderRuleEditor(initialEntry = '/policy/rules/editor') {
  render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <RuleEditor />
    </MemoryRouter>,
  );
}

async function advanceTimersByTime(milliseconds: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(milliseconds);
  });
}

type PolicyBackedFetchOptions = {
  preview?: unknown;
  previewResponse?: (
    input: RequestInfo | URL,
    init: RequestInit | undefined,
  ) => Promise<Response>;
  previewStatus?: number;
  previewBody?: unknown;
  createRule?: PolicyRule;
  createStatus?: number;
  createBody?: unknown;
  patchRule?: PolicyRule;
  mutationEtag?: string;
};

function policyBackedFetch(
  policy: PolicyDocument,
  policyEtag: string,
  options: PolicyBackedFetchOptions = {},
) {
  return vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');
    const method = init?.method ?? 'GET';

    if (url.pathname === '/v1/admin/policy' && method === 'GET') {
      return Promise.resolve(jsonResponse(200, policy, { ETag: policyEtag, 'x-greengateway-policy-write': 'true' }));
    }

    if (url.pathname === '/v1/admin/traffic/endpoints' && method === 'GET') {
      return Promise.resolve(
        jsonResponse(200, {
          endpoints: [
            {
              method: 'GET',
              endpoint_template: '/api/users/{id}',
              first_seen: '2026-07-04T08:00:00Z',
              last_seen: '2026-07-04T09:00:00Z',
              call_count: 4,
              distinct_principal_count: 2,
              is_new: false,
              reviewed: true,
              reviewed_at: '2026-07-04T09:05:00Z',
              reviewed_by: 'operator',
              covered_by_rule: false,
              latency: {
                count: 4,
                p50_ms: 5,
                p95_ms: 8,
                p99_ms: 9,
              },
              status_counts: [{ status: 200, count: 4 }],
            },
          ],
          next_cursor: null,
        }),
      );
    }

    if (
      url.pathname === '/v1/admin/policy/rules/preview' &&
      method === 'POST'
    ) {
      if (options.previewResponse) {
        return options.previewResponse(input, init);
      }
      return Promise.resolve(
        jsonResponse(
          options.previewStatus ?? 200,
          options.preview ??
            options.previewBody ?? {
              match_count: 0,
              scanned_event_count: 0,
              scan_truncated: false,
              complete: true,
              sample_strategy: 'newest_matches',
              samples: [],
            },
        ),
      );
    }

    if (url.pathname === '/v1/admin/policy/rules' && method === 'POST') {
      return Promise.resolve(
        jsonResponse(
          options.createStatus ?? 201,
          options.createRule ??
            options.createBody ?? {
              id: 'rule-generated-1',
              methods: [],
              path: '/reports/**',
              principal: {
                roles: [],
                issuers: [],
                auth_methods: [],
                principal_ids: [],
              },
              action: 'deny',
            },
          { ETag: options.mutationEtag ?? 'W/"policy-2"' },
        ),
      );
    }

    if (
      url.pathname === '/v1/admin/policy/rules/support-read' &&
      method === 'PATCH'
    ) {
      return Promise.resolve(
        jsonResponse(
          200,
          options.patchRule ?? {
            id: 'support-read',
            methods: ['GET'],
            path: '/api/users/{id}',
            principal: {
              roles: ['support'],
              issuers: [],
              auth_methods: ['bearer_token'],
              principal_ids: [],
            },
            action: 'shadow',
          },
          { ETag: options.mutationEtag ?? 'W/"policy-2"' },
        ),
      );
    }

    return Promise.resolve(jsonResponse(404, { error: 'not found' }));
  });
}

function previewRequests(fetchMock: ReturnType<typeof vi.fn>) {
  return fetchMock.mock.calls.filter(
    ([input, init]) =>
      String(input).endsWith('/policy/rules/preview') && init?.method === 'POST',
  );
}

type Deferred<T> = {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
};

function createDeferred<T>(): Deferred<T> {
  let resolve: Deferred<T>['resolve'] | undefined;
  let reject: Deferred<T>['reject'] | undefined;
  const promise = new Promise<T>((innerResolve, innerReject) => {
    resolve = innerResolve;
    reject = innerReject;
  });

  if (!resolve || !reject) {
    throw new Error('Failed to create deferred promise');
  }

  return { promise, resolve, reject };
}

function previewResponseFixture(matchCount: number, path: string) {
  return {
    match_count: matchCount,
    scanned_event_count: 25,
    scan_truncated: false,
    complete: true,
    sample_strategy: 'newest_matches',
    samples: [
      previewSample({
        event_id: `evt-${matchCount}`,
        path,
      }),
    ],
  };
}

function policyFixture(overrides: Partial<PolicyDocument> = {}): PolicyDocument {
  return {
    schema_version: '0.1.0',
    default_action: 'deny',
    enforcement_mode: 'enforce',
    roles: {
      support: { permissions: ['tickets:read'] },
      admin: { permissions: ['*'] },
    },
    routes: [],
    rules: [],
    ...overrides,
  };
}

function previewSample(overrides: Record<string, unknown> = {}) {
  return {
    event_id: 'evt-1',
    timestamp: '2026-07-04T10:00:00Z',
    request_id: 'req-1',
    source_ip: '203.0.113.10',
    user_agent: 'vitest',
    method: 'GET',
    path: '/api/users/123',
    actor: null,
    status: 200,
    policy_decision: 'allow',
    matched_rule_id: 'existing-rule',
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
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}

function headerValue(
  headers: HeadersInit | undefined,
  name: string,
): string | null {
  if (!headers) {
    return null;
  }
  if (headers instanceof Headers) {
    return headers.get(name);
  }
  if (Array.isArray(headers)) {
    return (
      headers.find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1] ??
      null
    );
  }
  const match = Object.entries(headers).find(
    ([key]) => key.toLowerCase() === name.toLowerCase(),
  );
  return match?.[1] ?? null;
}

/** Presses Save rule and, when the editor asks, confirms the publish. */
function clickSave() {
  fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
  const confirm = screen.queryByRole('button', { name: 'Confirm and publish' });
  if (confirm) fireEvent.click(confirm);
}
