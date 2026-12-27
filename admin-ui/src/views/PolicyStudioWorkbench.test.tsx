import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SIGNATURE_LIMITATION } from '../lib/policyEvidence';
import { clearMemoryToken } from '../lib/auth';
import { PolicyStudioView } from './PolicyStudioView';
import { freshnessReasonText } from './policy-studio/suggestions/model';

const DRAFT_ID = `pd_${'a'.repeat(32)}`;
const JOB_ID = `rpl_${'b'.repeat(32)}`;
const LIVE_ETAG = '"sha256:live-1"';
const READ = 'admin:policy:read';
const WRITE = 'admin:policy:write';
const SIMULATE = 'admin:policy:simulate';
const AUDIT = 'admin:audit:read';
const WAIT = { timeout: 4000 };
const SNAPSHOT_DIGEST = `sha256:${'0'.repeat(64)}`;
const ANALYZE = 'admin:policy:analyze';
const FINGERPRINT = `sha256:${'f'.repeat(64)}`;
const SUPPRESSION_ID = `pas_${'c'.repeat(32)}`;
const EVIDENCE = 'admin:policy:evidence:read';
const RUN_ID = `evr_${'e'.repeat(32)}`;
const RUN_DIGEST = `sha256:${'a'.repeat(64)}`;
const RUN_ETAG = `"sha256:${'b'.repeat(64)}"`;
const RUN_EXPIRES = '2026-12-01T11:00:00Z';
const STORED_CANARY = 'stored-package-canary-7f3a';

// These tests cover every view and section, which the simple view hides.
beforeEach(() => {
  window.localStorage.setItem('greengateway_policy_studio_show_all', '1');
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  clearMemoryToken();
  vi.useRealTimers();
});

// Lets ten seconds of timers fire after a refusal is shown, so a resend the
// Studio scheduled on a timer would reach the request count. Needs fake timers
// installed before the request is sent.
async function letTimersRun() {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(10_000);
  });
}

describe('Policy Studio workbench', () => {
  it('downloads the gateway package for the saved draft and shows its limitations', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, ANALYZE, 'admin:policy:evidence:read'] });
    const digest = 'sha256:' + 'a'.repeat(64);
    const source = JSON.stringify({
      schema_version: 'policy-evidence.v1',
      manifest: [{ name: 'report', digest }],
      report: {
        schema_version: 'policy-evidence-report.v1', candidate_kind: 'draft',
        draft: { draft_id: DRAFT_ID, draft_etag: '"sha256:draft-r1"', revision: 1 },
        completeness: 'incomplete', limitations: ['tests_not_included'],
        trust: { signed: false, statement: 'This package is unsigned.' },
      },
      report_markdown: '# Evidence\n\nThis package is unsigned.',
    }, null, 2);
    gateway.evidence = () => new Response(source, { headers: {
      'content-type': 'application/vnd.greengateway.policy-evidence+json',
      'x-greengateway-policy-evidence-completeness': 'incomplete',
      'x-greengateway-policy-evidence-candidate-kind': 'draft',
      'x-greengateway-policy-evidence-digest': digest,
    } });
    const createObjectURL = vi.fn((_blob: Blob) => 'blob:package');
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', class extends URL {
      static createObjectURL = createObjectURL;
      static revokeObjectURL = revokeObjectURL;
    });
    renderStudio(gateway);
    await openDraft();
    openView('Evidence');
    const panel = viewPanel('Evidence');
    fireEvent.click(within(panel).getByLabelText('Structural analysis'));
    expect((within(panel).getByLabelText('Completed replay job ID') as HTMLInputElement).disabled).toBe(true);
    fireEvent.click(within(panel).getByRole('button', { name: 'Generate evidence package' }));
    const link = await within(panel).findByRole('link', { name: 'Download canonical JSON' }, WAIT);
    expect(link.getAttribute('download')).toBe('policy-draft-evidence.json');
    expect(within(panel).getByText('Evidence incomplete · Unsigned').getAttribute('role')).toBe('status');
    expect(within(panel).getByText('tests_not_included')).toBeTruthy();
    expect(await createObjectURL.mock.calls[0][0].text()).toBe(source);
    const [request] = gateway.requests('POST', '/v1/admin/policy/evidence');
    expect(JSON.parse(request.body!)).toEqual({
      schema_version: 'policy-evidence-request.v1',
      draft: { draft_id: DRAFT_ID, draft_etag: '"sha256:draft-r1"' },
      analysis: true,
    });
    fireEvent.change(within(panel).getByLabelText('Candidate'), { target: { value: 'publication' } });
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:package');
    expect(within(panel).queryByRole('link')).toBeNull();
    fireEvent.change(within(panel).getByLabelText('Version from policy history'), { target: { value: '7' } });
    fireEvent.click(within(panel).getByRole('button', { name: 'Generate evidence package' }));
    expect(await within(panel).findByRole('alert')).toBeTruthy();
    expect(JSON.parse(gateway.requests('POST', '/v1/admin/policy/evidence')[1].body!).publication).toEqual({ version: 7 });
    expect(within(panel).queryByRole('link')).toBeNull();
  });

  it('requires evidence-read even when policy write is granted', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE] });
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    expect(within(viewPanel('Evidence')).getByRole('note').textContent).toContain('admin:policy:evidence:read');
    expect(within(viewPanel('Evidence')).queryByRole('button')).toBeNull();
    expect(gateway.requests('POST', '/v1/admin/policy/evidence')).toEqual([]);
  });

  it('discards a pending export on leaving Evidence and keeps refusal payloads private', async () => {
    const gateway = fakeGateway({ permissions: [READ, 'admin:policy:evidence:read'] });
    let finish!: (response: Response) => void;
    const pending = new Promise<Response>(resolve => { finish = resolve; });
    const fetchNormally = gateway.fetch.getMockImplementation()!;
    let exportSignal: AbortSignal | null = null;
    let listSignal: AbortSignal | null = null;
    gateway.fetch.mockImplementation((input, init) => {
      if (!exportSignal && String(input).endsWith('/policy/evidence') && init?.method === 'POST') {
        exportSignal = init?.signal ?? null;
        return pending;
      }
      if (!listSignal && String(input).endsWith('/policy/evidence') && init?.method === undefined) {
        listSignal = init?.signal ?? null;
        return new Promise<Response>(() => {});
      }
      return fetchNormally(input, init);
    });
    gateway.evidence = () => jsonResponse(503, { reason: 'opaque_example', error: 'private upstream text' });
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    function requestPublication() {
      const panel = viewPanel('Evidence');
      fireEvent.change(within(panel).getByLabelText('Version from policy history'), { target: { value: '4' } });
      fireEvent.click(within(panel).getByRole('button', { name: 'Generate evidence package' }));
    }
    requestPublication();
    openView('Edit');
    expect(exportSignal).toHaveProperty('aborted', true);
    expect(listSignal).toHaveProperty('aborted', true);
    openView('Evidence');
    finish(jsonResponse(200, {}));
    requestPublication();
    const alert = await within(viewPanel('Evidence')).findByRole('alert');
    expect(alert.textContent).toContain('HTTP 503');
    expect(alert.textContent).not.toMatch(/private upstream text|opaque_example/);
    expect(within(viewPanel('Evidence')).queryByRole('link')).toBeNull();
  });

  it('explains a refused export as busy or at the stored-package limit without the response text', async () => {
    const gateway = fakeGateway({ permissions: [READ, 'admin:policy:evidence:read'] });
    gateway.evidence = () => jsonResponse(429, {
      reason: 'policy_evidence_run_owner_quota_exceeded',
      error: 'private upstream text',
      max_evidence_runs_per_owner: 8,
    });
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    const panel = viewPanel('Evidence');
    fireEvent.change(within(panel).getByLabelText('Version from policy history'), { target: { value: '4' } });
    fireEvent.click(within(panel).getByRole('button', { name: 'Generate evidence package' }));
    const alert = await within(viewPanel('Evidence')).findByRole('alert');
    expect(alert.textContent).toContain(
      'The gateway is busy generating evidence, or the limit of stored evidence packages (kept for one hour) is reached. Try again later.',
    );
    expect(alert.textContent).not.toMatch(/private upstream text|policy_evidence_run_owner_quota_exceeded|already generating/);
  });

  it('shows the stored run id and expiry after generating a package', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    const source = publicationPackage();
    gateway.evidence = () => packageResponse(source);
    stubBlobUrls();
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    generatePublication();
    const result = await screen.findByRole('region', { name: 'Evidence package' }, WAIT);
    await within(result).findByRole('link', { name: 'Download canonical JSON' }, WAIT);
    expect(within(result).getByText((_, element) => element?.tagName === 'P' &&
      element.textContent === `Stored on the gateway as ${RUN_ID} until 2026-12-01 11:00:00 UTC.`)).toBeTruthy();
    const expiry = result.querySelector(`time[datetime="${RUN_EXPIRES}"]`);
    expect(expiry?.textContent).toBe('2026-12-01 11:00:00 UTC');

    gateway.evidence = () => packageResponse(source, { run: false });
    generatePublication();
    const unstored = await within(viewPanel('Evidence')).findByText('This package was not reported as stored.', {}, WAIT);
    expect(unstored).toBeTruthy();
    expect(within(viewPanel('Evidence')).queryByText(/Stored on the gateway as/)).toBeNull();
  });

  it('lists stored packages when the panel opens and again after a package is generated', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    gateway.evidenceRuns = () => runList([storedRun()], 1800);
    gateway.evidence = () => packageResponse(publicationPackage());
    stubBlobUrls();
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    const region = screen.getByRole('region', { name: 'Stored packages' });
    const list = await within(region).findByRole('list', { name: 'Your stored evidence packages' }, WAIT);
    expect(gateway.requests('GET', '/v1/admin/policy/evidence')).toHaveLength(1);
    expect(within(region).getByText('1 of 8')).toBeTruthy();
    expect(within(region).getByText(
      'Each package you generate is kept on the gateway for 30 minutes, visible only to you, and can be downloaded again until it expires.',
    )).toBeTruthy();
    const item = within(list).getByRole('listitem');
    expect(item.textContent).toContain(RUN_ID);
    expect(item.textContent).toContain('Publication 7');
    expect(item.textContent).toContain('Complete');
    expect(item.textContent).toContain('No optional sections');
    expect(item.textContent).toContain('1234 bytes');
    expect(item.textContent).toContain(RUN_DIGEST);
    expect(item.textContent).toContain(RUN_ETAG);
    generatePublication();
    await within(viewPanel('Evidence')).findByRole('link', { name: 'Download canonical JSON' }, WAIT);
    await waitFor(() => expect(gateway.requests('GET', '/v1/admin/policy/evidence')).toHaveLength(2), WAIT);
  });

  it('fetches a stored package by id and offers the same bytes for download', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    const source = publicationPackage();
    gateway.evidenceRuns = () => runList([storedRun()]);
    gateway.evidenceRun = (id) => id === RUN_ID ? packageResponse(source) : jsonResponse(404, {});
    const createObjectURL = stubBlobUrls();
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    fireEvent.click(await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT));
    const link = await within(viewPanel('Evidence')).findByRole('link', { name: 'Download canonical JSON' }, WAIT);
    expect(link.getAttribute('download')).toBe('policy-evidence.json');
    expect(await createObjectURL.mock.calls[0][0].text()).toBe(source);
    const [request] = gateway.requests('GET', `/v1/admin/policy/evidence/${RUN_ID}`);
    expect(request.headers.get('Accept')).toBe('application/vnd.greengateway.policy-evidence+json');
    expect(within(viewPanel('Evidence')).getByRole('region', { name: 'Evidence package' }).textContent)
      .toContain(`Stored on the gateway as ${RUN_ID}`);
    expect(gateway.requests('POST', '/v1/admin/policy/evidence')).toEqual([]);
  });

  it('shows fixed text for list and fetch refusals and never the response text', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    let listStatus: number | null = null;
    gateway.evidenceRuns = () => listStatus === null ? runList([storedRun()]) : refusal(listStatus);
    renderStudio(gateway);
    await studioLoaded();
    const listRows: Array<[number | null, string]> = [
      [404, 'The gateway could not list stored evidence packages (HTTP 404).'],
      [410, 'The gateway could not list stored evidence packages (HTTP 410).'],
      [429, 'The gateway is busy. Try again later.'],
      [503, 'Stored evidence packages are unavailable right now. Try again later.'],
      [null, 'The list of stored evidence packages could not be read.'],
    ];
    for (const [status, text] of listRows) {
      listStatus = status;
      if (status === null) {
        gateway.failNext('GET', '/v1/admin/policy/evidence', new TypeError('private upstream text'));
      }
      openView('Edit');
      openView('Evidence');
      const region = screen.getByRole('region', { name: 'Stored packages' });
      await waitFor(() => expect(within(region).getByRole('alert').textContent).toBe(text), WAIT);
      expect(document.body.textContent).not.toContain('private upstream text');
    }

    listStatus = null;
    openView('Edit');
    openView('Evidence');
    const fetchButton = () => screen.getByRole('button', { name: `Fetch package ${RUN_ID}` });
    await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT);
    const fetchRows: Array<[number | null, string]> = [
      [404, 'This stored package was not found. It may have expired.'],
      [410, 'This stored package has expired.'],
      [429, 'The gateway is busy. Try again later.'],
      [503, 'The gateway could not release the stored package. Try again later.'],
      [null, 'The stored package could not be read.'],
    ];
    for (const [status, text] of fetchRows) {
      const listed = gateway.requests('GET', '/v1/admin/policy/evidence').length;
      if (status === null) {
        gateway.failNext('GET', `/v1/admin/policy/evidence/${RUN_ID}`, new TypeError('private upstream text'));
      } else {
        gateway.evidenceRun = () => refusal(status);
      }
      await waitFor(() => expect((fetchButton() as HTMLButtonElement).disabled).toBe(false), WAIT);
      fireEvent.click(fetchButton());
      await waitFor(() => expect(within(viewPanel('Evidence')).getByRole('alert').textContent).toBe(text), WAIT);
      expect(document.body.textContent).not.toContain('private upstream text');
      // Only a run that is gone reloads the list.
      const reloads = status === 404 || status === 410 ? 1 : 0;
      await waitFor(() => expect(gateway.requests('GET', '/v1/admin/policy/evidence')).toHaveLength(listed + reloads), WAIT);
    }

    for (const status of [403, 401]) {
      for (const step of ['list', 'fetch'] as const) {
        cleanup();
        clearMemoryToken();
        const refused = fakeGateway({ permissions: [READ, EVIDENCE] });
        refused.evidenceRuns = () => step === 'list' ? refusal(status) : runList([storedRun()]);
        refused.evidenceRun = () => refusal(status);
        renderStudio(refused);
        await studioLoaded();
        openView('Evidence');
        if (step === 'fetch') {
          fireEvent.click(await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT));
          await waitFor(() => expect(refused.requests('GET', `/v1/admin/policy/evidence/${RUN_ID}`)).toHaveLength(1), WAIT);
        } else {
          await waitFor(() => expect(refused.requests('GET', '/v1/admin/policy/evidence')).toHaveLength(1), WAIT);
        }
        await new Promise(resolve => setTimeout(resolve, 50));
        expect(document.body.textContent).not.toContain('private upstream text');
      }
    }
  });

  it('answers each refused evidence request with fixed text and sends it once', async () => {
    const EVIDENCE_PATH = '/v1/admin/policy/evidence';
    const PRIVATE = /private upstream text|opaque_example/;
    const changed = 'The candidate or replay binding changed. Review your selection and try again.';
    // The text `evidenceFailure` (EvidencePanel.tsx) returns for each status.
    const rows: Array<[number | null, string]> = [
      [409, changed],
      [412, changed],
      [413, 'The gateway could not release the evidence package (HTTP 413).'],
      [422, 'The gateway could not generate a package from these inputs. Review the candidate and optional evidence.'],
      [428, 'The gateway could not release the evidence package (HTTP 428).'],
      [429, 'The gateway is busy generating evidence, or the limit of stored evidence packages (kept for one hour) is reached. Try again later.'],
      [503, 'The gateway could not release the evidence package (HTTP 503).'],
      [null, 'The package could not be read for this candidate.'],
    ];
    for (const [status, text] of rows) {
      cleanup();
      clearMemoryToken();
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
      gateway.evidence = () => jsonResponse(status ?? 500, { error: 'private upstream text', reason: 'opaque_example' });
      if (status === null) {
        gateway.failNext('POST', EVIDENCE_PATH, new TypeError('Failed to fetch'));
      }
      renderStudio(gateway);
      await studioLoaded();
      openView('Evidence');
      generatePublication();
      await waitFor(
        () => expect(within(viewPanel('Evidence')).getByRole('alert').textContent, String(status)).toBe(text),
        WAIT,
      );
      await waitFor(() => expect(gateway.requests('POST', EVIDENCE_PATH)).toHaveLength(1), WAIT);
      expect(document.body.textContent).not.toMatch(PRIVATE);
      await letTimersRun();
      expect(gateway.requests('POST', EVIDENCE_PATH), String(status)).toHaveLength(1);
      vi.useRealTimers();
    }

    // A 401 or 403 also changes the session's capabilities, which unmounts
    // the panel and aborts the request, so `evidenceFailure`'s own 401 and
    // 403 texts are never shown.
    for (const status of [401, 403]) {
      cleanup();
      clearMemoryToken();
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
        gateway.evidence = () => jsonResponse(status, { error: 'private upstream text', reason: 'opaque_example' });
        renderStudio(gateway);
        await studioLoaded();
        openView('Evidence');
        // Counted before the request: the reload a 403 starts can run at
        // once when the first capability read is already 5 s old.
        const capabilityReads = gateway.requests('GET', '/v1/admin/capabilities').length;
        generatePublication();
        await waitFor(() => expect(gateway.requests('POST', EVIDENCE_PATH)).toHaveLength(1), WAIT);
        if (status === 401) {
          // The ended session leaves the Studio asking for a sign-in; no
          // Evidence panel remains to show a refusal.
          await screen.findByRole('button', { name: 'Retry permissions' }, WAIT);
        } else {
          await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
          await waitFor(
            () => expect(gateway.requests('GET', '/v1/admin/capabilities').length).toBeGreaterThan(capabilityReads),
            WAIT,
          );
          const region = await screen.findByRole('region', { name: 'Stored packages' }, WAIT);
          expect(within(viewPanel('Evidence')).queryByRole('alert')).toBeNull();
          expect(region).toBeTruthy();
        }
        await letTimersRun();
        expect(gateway.requests('POST', EVIDENCE_PATH)).toHaveLength(1);
        expect(document.body.textContent).not.toMatch(PRIVATE);
      } finally {
        vi.useRealTimers();
      }
    }
    // Ten renders, one per row, and a throttled capability reload.
  }, 30_000);

  it('a refused list is not requested again until the operator asks', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
      let refused = false;
      gateway.evidenceRuns = () => {
        if (refused) return runList([]);
        refused = true;
        return refusal(403);
      };
      const listRequests = () => gateway.requests('GET', '/v1/admin/policy/evidence');
      renderStudio(gateway);
      await studioLoaded();
      openView('Evidence');
      await waitFor(() => expect(listRequests()).toHaveLength(1), WAIT);
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
      const text = await screen.findByText('This session cannot list stored evidence packages.', {}, { timeout: 7_000 });
      const region = screen.getByRole('region', { name: 'Stored packages' });
      expect(within(region).getByRole('alert')).toBe(text);
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
      // The capabilities were read again, so the panel did remount.
      expect(gateway.requests('GET', '/v1/admin/capabilities').length).toBeGreaterThanOrEqual(2);
      expect(listRequests()).toHaveLength(1);
      fireEvent.click(within(region).getByRole('button', { name: 'Try again' }));
      await within(region).findByText('No stored packages.', {}, WAIT);
      expect(listRequests()).toHaveLength(2);
      expect(within(region).queryByRole('alert')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('a refused list that loads after a generated package shows no refusal', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
      let refused = false;
      gateway.evidenceRuns = () => {
        if (refused) return runList([storedRun()]);
        refused = true;
        return refusal(403);
      };
      gateway.evidence = () => packageResponse(publicationPackage());
      stubBlobUrls();
      const listRequests = () => gateway.requests('GET', '/v1/admin/policy/evidence');
      renderStudio(gateway);
      await studioLoaded();
      openView('Evidence');
      await waitFor(() => expect(listRequests()).toHaveLength(1), WAIT);
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
      await screen.findByText('This session cannot list stored evidence packages.', {}, { timeout: 7_000 });
      expect(gateway.requests('GET', '/v1/admin/capabilities').length).toBeGreaterThanOrEqual(2);
      expect(listRequests()).toHaveLength(1);
      generatePublication();
      const region = screen.getByRole('region', { name: 'Stored packages' });
      await within(region).findByRole('list', { name: 'Your stored evidence packages' }, WAIT);
      expect(listRequests()).toHaveLength(2);
      expect(within(region).queryByRole('alert')).toBeNull();
      expect(within(region).queryByRole('button', { name: 'Try again' })).toBeNull();
      expect(document.body.textContent).not.toContain('This session cannot list stored evidence packages.');
    } finally {
      vi.useRealTimers();
    }
  });

  it('a refused fetch shows its fixed text once the panel remounts, then forgets it', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
      gateway.evidenceRuns = () => runList([storedRun()]);
      gateway.evidenceRun = () => refusal(403);
      renderStudio(gateway);
      await studioLoaded();
      openView('Evidence');
      fireEvent.click(await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT));
      await waitFor(() => expect(gateway.requests('GET', `/v1/admin/policy/evidence/${RUN_ID}`)).toHaveLength(1), WAIT);
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
      const text = 'This session lacks a permission this stored package requires.';
      await waitFor(() => expect(within(viewPanel('Evidence')).getByRole('alert').textContent).toBe(text), { timeout: 7_000 });
      expect(document.body.textContent).not.toContain('private upstream text');
      // Shown once: the next mount starts without it.
      openView('Edit');
      openView('Evidence');
      await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT);
      expect(document.body.textContent).not.toContain(text);
    } finally {
      vi.useRealTimers();
    }
  });

  it('focus moves to the stored packages heading when a fetched run is gone', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    let gone = false;
    gateway.evidenceRuns = () => runList(gone ? [] : [storedRun()]);
    gateway.evidenceRun = () => {
      gone = true;
      return refusal(404);
    };
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    const button = await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT);
    button.focus();
    fireEvent.click(button);
    button.blur();
    await within(viewPanel('Evidence')).findByText('This stored package was not found. It may have expired.', {}, WAIT);
    const region = screen.getByRole('region', { name: 'Stored packages' });
    await within(region).findByText('No stored packages.', {}, WAIT);
    const heading = within(region).getByRole('heading', { name: 'Stored packages' });
    await waitFor(() => expect(document.activeElement).toBe(heading), WAIT);
  });

  it('a run whose sections need a missing permission cannot be fetched', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    gateway.evidenceRuns = () => runList([
      storedRun({ sections: { tests: false, simulation: false, analysis: true, replay: false } }),
    ]);
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    const button = await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    const item = button.closest('li')!;
    expect(item.textContent).toContain('Includes analysis');
    expect(within(item).getByText('Requires admin:policy:analyze.')).toBeTruthy();
    fireEvent.click(button);
    expect(gateway.requests('GET', `/v1/admin/policy/evidence/${RUN_ID}`)).toEqual([]);
  });

  it('the stored packages list is labelled and operable by keyboard', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    let release!: (response: Response) => void;
    gateway.evidenceRuns = () => new Promise<Response>(resolve => { release = resolve; });
    gateway.evidenceRun = () => packageResponse(publicationPackage());
    stubBlobUrls();
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    const region = screen.getByRole('region', { name: 'Stored packages' });
    await waitFor(() => expect(within(region).getByRole('status').textContent).toBe('Loading stored packages…'), WAIT);
    release(runList([storedRun()]));
    const list = await within(region).findByRole('list', { name: 'Your stored evidence packages' }, WAIT);
    expect(within(region).queryByRole('status')).toBeNull();
    const times = list.querySelectorAll('time');
    expect(times).toHaveLength(2);
    expect([...times].map(time => [time.getAttribute('datetime'), time.textContent])).toEqual([
      ['2026-12-01T10:00:00Z', '2026-12-01 10:00:00 UTC'],
      [RUN_EXPIRES, '2026-12-01 11:00:00 UTC'],
    ]);
    const button = within(list).getByRole('button', { name: `Fetch package ${RUN_ID}` });
    expect(button.textContent).toBe('Fetch package');
    expect(button.getAttribute('type')).toBe('button');
    button.focus();
    fireEvent.click(button);
    // A browser moves focus off a button that becomes disabled.
    button.blur();
    await within(viewPanel('Evidence')).findByRole('link', { name: 'Download canonical JSON' }, WAIT);
    await waitFor(() => expect(document.activeElement).toBe(button), WAIT);

    gateway.evidenceRuns = () => refusal(503);
    openView('Edit');
    openView('Evidence');
    const failed = screen.getByRole('region', { name: 'Stored packages' });
    await waitFor(() => expect(within(failed).getByRole('alert').textContent)
      .toBe('Stored evidence packages are unavailable right now. Try again later.'), WAIT);
  });

  async function fetchedPackage(gateway: ReturnType<typeof fakeGateway>, source: string) {
    gateway.evidenceRuns = () => runList([storedRun()]);
    gateway.evidenceRun = () => packageResponse(source);
    const createObjectURL = stubBlobUrls();
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    fireEvent.click(await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT));
    const result = await screen.findByRole('region', { name: 'Evidence package' }, WAIT);
    return { result, createObjectURL };
  }

  it('signs a stored package without sending a body and states exactly what the signature shows', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE, 'admin:policy:evidence:export'] });
    const source = publicationPackage();
    gateway.attestation = () => attestationResponse(source);
    const { result, createObjectURL } = await fetchedPackage(gateway, source);
    fireEvent.click(within(result).getByRole('button', { name: 'Sign package' }));
    const signature = await within(result).findByRole('group', { name: 'Package signature' }, WAIT);
    const link = await within(signature).findByRole('link', { name: 'Download signature' }, WAIT);
    expect(link.getAttribute('download')).toBe('policy-evidence.attestation.json');
    expect(await createObjectURL.mock.calls.at(-1)![0].text()).toBe(await attestationResponse(source).text());
    expect(signature.textContent).toContain(SIGNING_KEY);
    expect(signature.textContent).toContain('This page does not check the signature.');
    expect(within(signature).getByText(
      'The signature proves that the evidence package was produced by the holder of the trusted signing key and was not changed afterward. It does not prove that the mutable SQLite/PostgreSQL audit source was complete or untampered before export.',
    )).toBeTruthy();
    // The package is the same bytes, which still say they are unsigned.
    expect(within(result).getByText('Evidence complete · Unsigned')).toBeTruthy();
    const [request] = gateway.requests('POST', `/v1/admin/policy/evidence/${RUN_ID}/attestation`);
    expect(request.body).toBeNull();
    expect(request.headers.get('Content-Type')).toBe('application/json');
  });

  it('shows no signature that is about another package or limits its meaning differently', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE, 'admin:policy:evidence:export'] });
    const source = publicationPackage();
    const { result } = await fetchedPackage(gateway, source);
    const button = within(result).getByRole('button', { name: 'Sign package' }) as HTMLButtonElement;
    const rows: Array<[() => Response, string]> = [
      [() => attestationResponse(source + ' '), 'The signature could not be read. The package is unchanged.'],
      [() => attestationResponse(source, { limitation: 'Certified safe.' }), 'The signature could not be read. The package is unchanged.'],
      [() => attestationResponse(source, { signer: { key_id: RUN_DIGEST } }), 'The signature could not be read. The package is unchanged.'],
      [() => refusal(409), 'This gateway has no evidence signing key. The package remains unsigned.'],
      [() => refusal(410), 'This stored package has expired. Generate it again to sign it.'],
      [() => refusal(429), 'The gateway is busy signing. Try again later.'],
      [() => refusal(503), 'The gateway could not sign the package right now. The package remains unsigned.'],
    ];
    for (const [index, [answer, text]] of rows.entries()) {
      gateway.attestation = answer;
      await waitFor(() => expect(button.disabled).toBe(false), WAIT);
      fireEvent.click(button);
      await waitFor(() => expect(gateway.requests('POST', `/v1/admin/policy/evidence/${RUN_ID}/attestation`))
        .toHaveLength(index + 1), WAIT);
      await waitFor(() => expect(within(result).getByRole('alert').textContent).toBe(text), WAIT);
      expect(within(result).queryByRole('group', { name: 'Package signature' })).toBeNull();
      expect(document.body.textContent).not.toMatch(/private upstream text|Certified safe/);
    }
  });

  it('offers no signature without the export permission', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    const { result } = await fetchedPackage(gateway, publicationPackage());
    expect((within(result).getByRole('button', { name: 'Sign package' }) as HTMLButtonElement).disabled).toBe(true);
    expect(within(result).getByText('Signing requires admin:policy:evidence:export.')).toBeTruthy();
  });

  it('keeps stored packages out of browser storage', async () => {
    const gateway = fakeGateway({ permissions: [READ, EVIDENCE] });
    const source = publicationPackage();
    gateway.evidenceRuns = () => runList([storedRun()]);
    gateway.evidenceRun = () => packageResponse(source);
    stubBlobUrls();
    renderStudio(gateway);
    await studioLoaded();
    openView('Evidence');
    fireEvent.click(await screen.findByRole('button', { name: `Fetch package ${RUN_ID}` }, WAIT));
    await within(viewPanel('Evidence')).findByRole('link', { name: 'Download canonical JSON' }, WAIT);
    for (const storage of [window.localStorage, window.sessionStorage]) {
      for (let index = 0; index < storage.length; index += 1) {
        const key = storage.key(index)!;
        const entry = key + '\n' + (storage.getItem(key) ?? '');
        for (const secret of [RUN_ID, RUN_DIGEST, source, STORED_CANARY]) {
          expect(entry).not.toContain(secret);
        }
      }
    }
  });

  it("simulates a case with the gateway's own routing and says what it was", async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await openDraft();
    openView('Simulate');
    const panel = viewPanel('Simulate');
    fireEvent.click(within(panel).getByRole('button', { name: 'Add case' }));
    fireEvent.change(within(panel).getByLabelText('Request path'), {
      target: { value: '/billing/7' },
    });
    fireEvent.change(within(panel).getByLabelText('Target kind'), {
      target: { value: 'gateway_routing' },
    });
    fireEvent.click(within(panel).getByRole('button', { name: 'Run simulation' }));

    expect(
      await within(panel).findByText(
        'Routing on this gateway: proxied by route billing-api (path prefix /billing).',
        undefined,
        WAIT,
      ),
    ).toBeTruthy();
    const [request] = gateway.requests('POST', '/v1/admin/policy/simulations');
    expect((JSON.parse(request.body ?? '{}') as { cases: unknown[] }).cases[0]).toMatchObject({
      request: { method: 'GET', path: '/billing/7', target: { kind: 'gateway_routing' } },
    });
  });

  it('simulates the unsaved draft against the live revision and shows each answer as a waterfall', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'unsaved-id' } });

    openView('Simulate');
    const panel = viewPanel('Simulate');
    expect((screen.getByRole('radio', { name: /The open draft/ }) as HTMLInputElement).checked).toBe(true);
    fireEvent.click(within(panel).getByRole('button', { name: 'Add case' }));
    fireEvent.change(within(panel).getByLabelText('Request path'), {
      target: { value: '/billing/7' },
    });
    fireEvent.click(within(panel).getByRole('button', { name: 'Run simulation' }));

    expect(await within(panel).findByText('Simulation result', undefined, WAIT)).toBeTruthy();
    const [request] = gateway.requests('POST', '/v1/admin/policy/simulations');
    const body = JSON.parse(request.body ?? '{}') as Record<string, unknown>;
    expect(body).toMatchObject({
      schema_version: 'policy-simulation.v1',
      base_etag: LIVE_ETAG,
      candidate: { source: 'inline', policy: { id: 'unsaved-id' } },
      trace: 'matched',
      projections: ['as_authored', 'enforce_all_shadow'],
    });
    expect(body.cases).toEqual([
      {
        id: 'case-1',
        kind: 'http',
        request: { method: 'GET', path: '/billing/7' },
        principal: { subject: 'synthetic-caller', roles: [], auth_method: 'bearer_token' },
      },
    ]);
    // The candidate travels as the exact text on screen.
    expect(request.body).toContain(`"policy":${JSON.stringify({ ...draftPolicy(), id: 'unsaved-id' }, null, 2)}`);

    const authored = within(panel).getByRole('region', { name: 'As authored, case case-1' });
    const candidate = within(authored).getByRole('list', { name: 'Candidate: decision' });
    expect(within(candidate).getByText('Deny')).toBeTruthy();
    expect(within(candidate).getByText('Shadow: a would-deny that is only observed')).toBeTruthy();
    expect(within(candidate).getByText('Would forward')).toBeTruthy();
    expect(within(authored).getByText(/A shadowed deny is still a deny, never an allow/)).toBeTruthy();
    expect(within(authored).getByText(/rule #1 \(position 0\), id watch-billing, action shadow/)).toBeTruthy();
    const live = within(authored).getByRole('list', { name: 'Live policy: decision' });
    expect(within(live).getByText('Allow')).toBeTruthy();
    expect(within(panel).getByText('Δ Changed from live')).toBeTruthy();
    const enforced = within(panel).getByRole('region', { name: 'Every shadow enforced, case case-1' });
    expect(within(enforced).getByText('■ Would block')).toBeTruthy();

    // The answer becomes the case's expectation, and the Test view runs it.
    fireEvent.click(within(panel).getByRole('button', { name: 'Expect the answer for case case-1 in tests' }));
    openView('Test');
    const tests = viewPanel('Test');
    expect((within(tests).getByLabelText('Expected decision') as HTMLSelectElement).value).toBe('deny');
    expect((within(tests).getByLabelText('Expected effect') as HTMLSelectElement).value).toBe('observe');
    fireEvent.click(within(tests).getByRole('button', { name: 'Run tests' }));

    expect(await within(tests).findByText('Test report', undefined, WAIT)).toBeTruthy();
    const [run] = gateway.requests('POST', '/v1/admin/policy/tests/runs');
    expect(run.headers.has('If-Match')).toBe(false);
    expect(JSON.parse(run.body ?? '{}')).toMatchObject({
      format: 'json',
      policy: { id: 'unsaved-id' },
      suite: {
        schema_version: 'policy-tests.v1',
        cases: [
          {
            id: 'case-1',
            expect: {
              logical: 'deny',
              effect: 'observe',
              reason: 'matched_rule',
              matched: { rule: 'watch-billing' },
            },
          },
        ],
      },
    });
    expect(within(tests).getAllByText('Passed').length).toBeGreaterThan(0);
    // Nothing the workbench did is a write.
    expect(gateway.log.filter((entry) => entry.method === 'PATCH' || entry.method === 'PUT')).toEqual([]);
    expect(gateway.live.policy).toEqual(draftPolicy());
  });

  it('offers runs only for the permissions the server reports', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE] });
    renderStudio(gateway);
    await openDraft();

    openView('Simulate');
    const simulate = viewPanel('Simulate');
    fireEvent.click(within(simulate).getByRole('button', { name: 'Add case' }));
    expect((within(simulate).getByRole('button', { name: 'Run simulation' }) as HTMLButtonElement).disabled).toBe(true);
    expect(
      within(simulate).getByText('Simulating needs admin:policy:read and admin:policy:simulate.'),
    ).toBeTruthy();

    openView('Impact');
    const impact = viewPanel('Impact');
    expect((within(impact).getByRole('button', { name: 'Start replay' }) as HTMLButtonElement).disabled).toBe(true);
    expect(
      within(impact).getByText(
        'Historical replay needs admin:policy:read, admin:policy:simulate and admin:audit:read.',
      ),
    ).toBeTruthy();
    expect(gateway.requests('POST', '/v1/admin/policy/simulations')).toHaveLength(0);
    expect(gateway.requests('POST', '/v1/admin/policy/replays')).toHaveLength(0);
  });

  it('reports a stale live revision and a refused case without a result', async () => {
    const gateway = fakeGateway();
    gateway.simulation = () =>
      jsonResponse(412, {
        error: 'stale',
        reason: 'policy_simulation_base_stale',
        current_etag: '"sha256:live-2"',
      });
    renderStudio(gateway);
    await openDraft();
    openView('Simulate');
    const panel = viewPanel('Simulate');
    fireEvent.click(within(panel).getByRole('button', { name: 'Add case' }));
    fireEvent.click(within(panel).getByRole('button', { name: 'Run simulation' }));

    expect(await within(panel).findByText('Live policy changed', undefined, WAIT)).toBeTruthy();
    const reads = gateway.requests('GET', '/v1/admin/policy').length;
    fireEvent.click(within(panel).getByRole('button', { name: 'Read the live policy again' }));
    await waitFor(() => expect(gateway.requests('GET', '/v1/admin/policy').length).toBe(reads + 1), WAIT);

    gateway.simulation = () =>
      jsonResponse(422, {
        error: 'policy simulation request is invalid',
        reason: 'policy_simulation_invalid',
        diagnostics: [
          { code: 'invalid_path', pointer: '/cases/0/request/path', message: 'The path is not a request path.' },
        ],
        diagnostics_truncated: false,
      });
    fireEvent.click(within(panel).getByRole('button', { name: 'Run simulation' }));

    expect(await within(panel).findByText('Simulation refused', undefined, WAIT)).toBeTruthy();
    expect(
      within(panel).getByText(/at case case-1 \(\/cases\/0\/request\/path\): The path is not a request path\./),
    ).toBeTruthy();
    expect(within(panel).getByRole('button', { name: 'Edit case case-1, 1 problem' })).toBeTruthy();
    expect(within(panel).queryByText('Simulation result')).toBeNull();
  });

  it('tests the live policy under If-Match and never reads an undecided case as a pass', async () => {
    const gateway = fakeGateway();
    gateway.testRun = () =>
      jsonResponse(200, {
        ...testReport('incomplete'),
        summary: { total: 1, passed: 0, failed: 0, incomplete: 1, errors: 0 },
        cases: [
          {
            id: 'case-1',
            pointer: '/cases/0',
            kind: 'http',
            status: 'incomplete',
            expected: { logical: 'allow' },
            actual: { logical: 'indeterminate', complete: false, limitation: 'missing_host_fact' },
            mismatches: ['logical'],
          },
        ],
      });
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    expect((screen.getByRole('radio', { name: /The open draft/ }) as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByRole('radio', { name: /The live policy/ }) as HTMLInputElement).checked).toBe(true);
    const tests = viewPanel('Test');
    fireEvent.click(within(tests).getByRole('button', { name: 'Add case' }));
    const run = within(tests).getByRole('button', { name: 'Run tests' }) as HTMLButtonElement;
    expect(run.disabled).toBe(true);
    expect(within(tests).getByText('Every case needs an expectation: case-1.')).toBeTruthy();

    fireEvent.change(within(tests).getByLabelText('Expected decision'), { target: { value: 'allow' } });
    expect(run.disabled).toBe(false);
    fireEvent.click(run);

    expect(await within(tests).findByText('Test report', undefined, WAIT)).toBeTruthy();
    const [request] = gateway.requests('POST', '/v1/admin/policy/tests/runs');
    expect(request.headers.get('If-Match')).toBe(LIVE_ETAG);
    expect(JSON.parse(request.body ?? '{}')).not.toHaveProperty('policy');
    expect(within(tests).getAllByText('Incomplete').length).toBeGreaterThan(0);
    expect(within(tests).getByText(/could not be decided\. An undecided case never passes/)).toBeTruthy();
    expect(within(tests).queryByText('Passed', { selector: '.badge' })).toBeNull();
    expect(within(tests).getByText('missing_host_fact')).toBeTruthy();
  });

  it('replays a window as a job, polls it, and shows no data as its own state', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, SIMULATE, AUDIT] });
    renderStudio(gateway);
    await openDraft();
    openView('Impact');
    const impact = viewPanel('Impact');
    expect(within(impact).getByText(/compare both policy decisions and forwarding changes/)).toBeTruthy();
    fireEvent.change(within(impact).getByLabelText('Record bound'), { target: { value: '500' } });
    fireEvent.click(within(impact).getByRole('button', { name: 'Start replay' }));

    expect((await within(impact).findAllByText('Queued', undefined, WAIT)).length).toBeGreaterThan(0);
    const [start] = gateway.requests('POST', '/v1/admin/policy/replays');
    const body = JSON.parse(start.body ?? '{}') as Record<string, unknown>;
    expect(body).toMatchObject({
      schema_version: 'policy-replay.v1',
      base_etag: LIVE_ETAG,
      candidate: { source: 'inline', policy: { id: 'billing-policy' } },
      max_records: 500,
    });
    expect(String(body.idempotency_key)).toMatch(/^studio-[0-9a-f]{32}$/);
    const window = body.window as { from: string; to?: string };
    expect(window.to).toBeUndefined();
    expect(Date.now() - Date.parse(window.from)).toBeGreaterThan(23 * 60 * 60 * 1000);

    expect(
      (await within(impact).findAllByText('◐ Completed, incomplete', undefined, { timeout: 6000 })).length,
    ).toBeGreaterThan(0);
    expect(gateway.requests('GET', `/v1/admin/policy/replays/${JOB_ID}`).length).toBeGreaterThan(0);
    expect(within(impact).getByText(/No decisions: nothing in this window could be replayed/)).toBeTruthy();
    expect(within(impact).getByText(/does not cover the whole window and satisfies no gate/)).toBeTruthy();
    expect(within(impact).getByText(/The live policy changed since this job was pinned/)).toBeTruthy();
    const changed = within(impact).getByText(/changed since this job started/);
    expect(changed.textContent).toContain(freshnessReasonText('tools_changed'));
    expect(changed.textContent).not.toContain(freshnessReasonText('resource_snapshot_incomplete'));
    expect(within(impact).queryByRole('region', { name: 'HTTP decisions' })).toBeNull();

    fireEvent.click(within(impact).getByRole('button', { name: 'Discard replay' }));
    const confirmation = within(impact).getByRole('group', { name: 'Discard this replay?' });
    fireEvent.click(within(confirmation).getByRole('button', { name: 'Confirm discard' }));
    expect(await within(impact).findByText('No replay started in this page yet.', undefined, WAIT)).toBeTruthy();
    expect(gateway.requests('DELETE', `/v1/admin/policy/replays/${JOB_ID}`)).toHaveLength(1);
  });

  it('checks an unconfirmed replay start under the same key instead of starting another', async () => {
    const gateway = fakeGateway({ permissions: [READ, SIMULATE, AUDIT] });
    gateway.failNext('POST', '/v1/admin/policy/replays', new TypeError('Failed to fetch'));
    renderStudio(gateway);
    await studioLoaded();
    openView('Impact');
    const impact = viewPanel('Impact');
    fireEvent.click(within(impact).getByRole('button', { name: 'Start replay' }));

    expect(await within(impact).findByText('Replay start not confirmed', undefined, WAIT)).toBeTruthy();
    expect((within(impact).getByRole('button', { name: 'Start replay' }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(within(impact).getByRole('button', { name: 'Check the unconfirmed replay' }));

    expect((await within(impact).findAllByText('Queued', undefined, WAIT)).length).toBeGreaterThan(0);
    const starts = gateway.requests('POST', '/v1/admin/policy/replays');
    expect(starts).toHaveLength(2);
    expect(starts[1].body).toBe(starts[0].body);
    expect(JSON.parse(starts[0].body ?? '{}')).toMatchObject({ candidate: { source: 'active' } });
  });

  it('lists the validator findings for review and opens one in the draft editor', async () => {
    const gateway = fakeGateway();
    gateway.validate = () =>
      jsonResponse(200, {
        ...validInspection(),
        diagnostics: [
          {
            code: 'default_action_allow',
            severity: 'risk',
            pointer: '/default_action',
            message: 'Requests that no rule or route matches are allowed.',
            remediation: 'Set default_action to deny.',
            blocks: { simulation: false, tests: false, publication: false, evidence: false },
          },
        ],
      });
    renderStudio(gateway);
    await openDraft();
    await screen.findByText('Valid, with 1 risk.', undefined, WAIT);

    openView('Optimize');
    const optimize = viewPanel('Optimize');
    expect(within(optimize).getByText('Risks to review (1)')).toBeTruthy();
    expect(within(optimize).getByText('Set default_action to deny.')).toBeTruthy();
    expect(within(optimize).getByText(/The analyzer, run below on request/)).toBeTruthy();
    expect(within(optimize).getByText(/does not mean the policy has\s+none of those problems/)).toBeTruthy();
    fireEvent.click(
      within(optimize).getByRole('button', {
        name: 'Edit in the draft: default_action_allow at /default_action',
      }),
    );
    await waitFor(() =>
      expect(screen.getByRole('tab', { name: 'Edit' }).getAttribute('aria-selected')).toBe('true'),
    );
    expect(screen.getByRole('tab', { name: /Overview/ }).getAttribute('aria-selected')).toBe('true');

    // The live policy, as a candidate, is validated as the text it is.
    openView('Optimize');
    const validations = gateway.requests('POST', '/v1/admin/policy/validate').length;
    fireEvent.click(screen.getByRole('radio', { name: /The live policy/ }));
    await waitFor(
      () => expect(gateway.requests('POST', '/v1/admin/policy/validate').length).toBe(validations + 1),
      WAIT,
    );
    expect(gateway.requests('POST', '/v1/admin/policy/validate').at(-1)?.body).toBe(
      JSON.stringify(draftPolicy(), null, 2),
    );
    expect(within(viewPanel('Optimize')).queryByRole('button', { name: /Edit in the draft/ })).toBeNull();
  });

  it('keeps cases in page memory and asks before leaving with them', async () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const gateway = fakeGateway();
    renderStudio(gateway);
    await studioLoaded();
    openView('Simulate');
    const panel = viewPanel('Simulate');
    fireEvent.click(within(panel).getByRole('button', { name: 'Add case' }));
    fireEvent.change(within(panel).getByLabelText('Subject'), { target: { value: 'synthetic-auditor' } });
    fireEvent.click(within(panel).getByRole('button', { name: 'Run simulation' }));
    await within(panel).findByText('Simulation result', undefined, WAIT);

    fireEvent.click(screen.getByRole('link', { name: 'Rules' }));
    expect(confirm).toHaveBeenCalledWith(
      'Your simulation and test cases are kept only in this page. Leave the Policy Studio and discard them?',
    );
    expect(screen.getByRole('heading', { name: 'Policy Studio' })).toBeTruthy();
    expect(setItem).not.toHaveBeenCalled();
    for (const request of gateway.log) {
      expect(request.path).not.toContain('synthetic-auditor');
    }
  });

  it('shows only the observed expansion counts returned for the selected replay', async () => {
    const gateway = fakeGateway({ permissions: [READ, ANALYZE, SIMULATE, AUDIT] });
    renderStudio(gateway);
    await studioLoaded();
    openView('Optimize');
    const panel = within(viewPanel('Optimize'));
    const input = panel.getByLabelText('Completed replay ID (optional)');
    fireEvent.change(input, { target: { value: JOB_ID } });
    fireEvent.click(panel.getByRole('button', { name: 'Run analysis' }));
    const replay = await panel.findByRole('region', { name: 'Observed replay expansions' }, WAIT);
    const observed = within(replay);
    expect(observed.getByText(/2 changed from blocked to forwarded/)).toBeTruthy();
    expect(observed.queryByText(/changed from logical deny to allow/)).toBeNull();
    expect(observed.getByText(/Incomplete replay.*scan_truncated/)).toBeTruthy();
    expect(observed.getByText(SNAPSHOT_DIGEST)).toBeTruthy();
    expect(observed.queryByRole('button')).toBeNull();
    const [request] = gateway.requests('POST', '/v1/admin/policy/analyses');
    expect(JSON.parse(request.body ?? '{}').replay_job_id).toBe(JOB_ID);
    fireEvent.change(input, { target: { value: '' } });
    expect(panel.getByText(/replay selection changed/)).toBeTruthy();
  });

  it('analyzes the live policy, suppresses a finding and expires the suppression', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    renderStudio(gateway);
    await studioLoaded();
    openView('Optimize');
    const optimize = viewPanel('Optimize');
    expect(within(optimize).queryByLabelText('Completed replay ID (optional)')).toBeNull();
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));

    expect(await within(optimize).findByText('rule_shadowed', undefined, WAIT)).toBeTruthy();
    const [analysis] = gateway.requests('POST', '/v1/admin/policy/analyses');
    expect(JSON.parse(analysis.body ?? '{}')).toEqual({
      schema_version: 'policy-analysis.v1',
      base_etag: LIVE_ETAG,
      candidate: { source: 'active' },
      format: 'json',
    });
    expect(within(optimize).getByText(/1 finding: 0 suppressed/)).toBeTruthy();

    fireEvent.click(within(optimize).getByRole('button', { name: 'Suppress rule_shadowed at /rules/1' }));
    const form = within(optimize).getByRole('form', { name: 'Suppress rule_shadowed at /rules/1' });
    const submit = within(form).getByRole('button', { name: 'Suppress finding' }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.change(within(form).getByLabelText('Reason'), {
      target: { value: 'kept on purpose for the alias lane' },
    });
    fireEvent.click(submit);

    expect(
      await within(optimize).findByText('Suppressed: reviewed, still reported', undefined, WAIT),
    ).toBeTruthy();
    expect(within(optimize).getByText(/kept on purpose for the alias lane/)).toBeTruthy();
    const [created] = gateway.requests('POST', '/v1/admin/policy/analyses/suppressions');
    expect(created.headers.get('If-Match')).toBe(LIVE_ETAG);
    const body = JSON.parse(created.body ?? '{}') as Record<string, unknown>;
    expect(body).toMatchObject({
      fingerprint: FINGERPRINT,
      code: 'rule_shadowed',
      reason: 'kept on purpose for the alias lane',
      resource_snapshot_digest: SNAPSHOT_DIGEST,
    });
    expect(String(body.expires_at)).toMatch(/^\d{4}-\d{2}-\d{2}T23:59:59Z$/);
    // A suppressed finding is still listed and cannot be suppressed twice.
    expect(within(optimize).queryByRole('button', { name: 'Suppress rule_shadowed at /rules/1' })).toBeNull();

    fireEvent.click(
      within(optimize).getByRole('button', {
        name: 'Expire the suppression of rule_shadowed at /rules/1',
      }),
    );
    expect(
      await within(optimize).findByText('↺ Suppression ended: the finding is open again', undefined, WAIT),
    ).toBeTruthy();
    const [expired] = gateway.requests('DELETE', `/v1/admin/policy/analyses/suppressions/${SUPPRESSION_ID}`);
    expect(expired.headers.get('If-Match')).toBe('"sha256:suppression-r1"');
    // Nothing here wrote the policy.
    expect(gateway.log.filter((entry) => entry.method === 'PATCH' || entry.method === 'PUT')).toEqual([]);
  });

  it('offers suppressions only to policy writers', async () => {
    const gateway = fakeGateway({ permissions: [READ, SIMULATE, ANALYZE] });
    renderStudio(gateway);
    await studioLoaded();
    openView('Optimize');
    const optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    expect(await within(optimize).findByText('rule_shadowed', undefined, WAIT)).toBeTruthy();
    expect(within(optimize).queryByRole('button', { name: /^Suppress / })).toBeNull();
  });

  it('analyzes the open draft as its text and offers no suppression of it', async () => {
    const writer = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    renderStudio(writer);
    await openDraft();
    openView('Optimize');
    const draftView = viewPanel('Optimize');
    fireEvent.click(within(draftView).getByRole('button', { name: 'Run analysis' }));
    expect(await within(draftView).findByText('rule_shadowed', undefined, WAIT)).toBeTruthy();
    expect(JSON.parse(writer.requests('POST', '/v1/admin/policy/analyses')[0].body ?? '{}')).toMatchObject({
      candidate: { source: 'inline', policy: { id: 'billing-policy' } },
    });
    expect(within(draftView).getByText(/Suppressions are bound to the live policy/)).toBeTruthy();
    expect(within(draftView).queryByRole('button', { name: /^Suppress / })).toBeNull();
  });

  it('says the analyzer needs its permission rather than offering it', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await studioLoaded();
    openView('Optimize');
    expect(
      within(viewPanel('Optimize')).getByText(/needs admin:policy:read and admin:policy:analyze/),
    ).toBeTruthy();
    expect(within(viewPanel('Optimize')).queryByRole('button', { name: 'Run analysis' })).toBeNull();
  });

  it('Test no longer says publication is ungated', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    expect(within(tests).queryByText(/no publication is gated/)).toBeNull();
    expect(within(tests).getByText(/every policy publication must pass the stored suite/)).toBeTruthy();
  });

  it('Test loads the stored suite and asks before replacing on-screen cases', async () => {
    const gateway = fakeGateway();
    gateway.suites.push(storedSuite());
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    expect(await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT)).toBeTruthy();
    expect(gateway.requests('GET', '/v1/admin/policy/tests')[0].headers.get('If-Match')).toBeNull();
    fireEvent.click(within(tests).getByRole('button', { name: 'Add case' }));

    fireEvent.click(within(tests).getByRole('button', { name: 'Load the stored suite' }));
    const ask = within(tests).getByRole('group', { name: 'Replace the cases on screen?' });
    expect(within(ask).getByText(/1 case on screen/)).toBeTruthy();
    fireEvent.click(within(ask).getByRole('button', { name: 'Cancel' }));
    expect(within(tests).getByRole('button', { name: /Edit case case-1/ })).toBeTruthy();

    fireEvent.click(within(tests).getByRole('button', { name: 'Load the stored suite' }));
    fireEvent.click(
      within(within(tests).getByRole('group', { name: 'Replace the cases on screen?' })).getByRole(
        'button',
        { name: 'Replace them with the stored suite' },
      ),
    );
    expect(within(tests).getByRole('button', { name: /Edit case stored-case/ })).toBeTruthy();
    expect(within(tests).queryByRole('button', { name: /Edit case case-1/ })).toBeNull();
    expect(within(tests).getByText(/The cases on screen were loaded from version 3\./)).toBeTruthy();
    expect(gateway.requests('PUT', '/v1/admin/policy/tests')).toEqual([]);
  });

  it('Test saves under If-Match and keeps on-screen cases when the stored suite changed (412)', async () => {
    const gateway = fakeGateway();
    gateway.suites.push(storedSuite());
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
    fireEvent.click(within(tests).getByRole('button', { name: 'Load the stored suite' }));
    addExpectedCase(tests);
    // Another operator replaces the suite after it was loaded here.
    gateway.suites.push(storedSuite(4, ['theirs']));

    fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
    let confirm = within(tests).getByRole('group', { name: 'Store these cases as the suite?' });
    expect(within(confirm).getByText(/Replaces stored version 3, which the cases on screen were loaded from/)).toBeTruthy();
    expect(within(confirm).getByText(/every later policy publication must pass the suite you store/)).toBeTruthy();
    fireEvent.click(within(confirm).getByRole('button', { name: 'Store the suite' }));

    expect(await within(tests).findByText('Stored suite changed', undefined, WAIT)).toBeTruthy();
    const [first] = gateway.requests('PUT', '/v1/admin/policy/tests');
    expect(first.headers.get('If-Match')).toBe('"sha256:suite-3"');
    expect(first.headers.get('If-None-Match')).toBeNull();
    // The cases on screen are kept, never replaced by what is stored now.
    expect(within(tests).getByRole('button', { name: /Edit case stored-case/ })).toBeTruthy();
    expect(within(tests).getByRole('button', { name: /Edit case case-2/ })).toBeTruthy();
    expect(within(tests).queryByRole('button', { name: /Edit case theirs/ })).toBeNull();
    expect(await within(tests).findByText(/Stored suite: version 4/, undefined, WAIT)).toBeTruthy();

    // Saving now replaces version 4, which was never loaded: it says so first.
    fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
    confirm = within(tests).getByRole('group', { name: 'Store these cases as the suite?' });
    expect(within(confirm).getByText(/replaces stored version 4, which the cases on screen were not loaded from/)).toBeTruthy();
    fireEvent.click(within(confirm).getByRole('button', { name: 'Store the suite' }));
    expect(await within(tests).findByText(/Stored as version 5\./, undefined, WAIT)).toBeTruthy();
    expect(gateway.requests('PUT', '/v1/admin/policy/tests')[1].headers.get('If-Match')).toBe('"sha256:suite-4"');
  });

  it('Test asks before replacing a stored suite the cases on screen were not loaded from', async () => {
    const gateway = fakeGateway();
    gateway.suites.push(storedSuite(3, ['one', 'two', 'three']));
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
    addExpectedCase(tests);

    fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
    const confirm = within(tests).getByRole('group', { name: 'Store these cases as the suite?' });
    expect(within(confirm).getByText(/replaces stored version 3, which the cases on screen were not loaded from/)).toBeTruthy();
    expect(within(confirm).getByText('Stored version 3: 3 cases (3 HTTP request).')).toBeTruthy();
    expect(within(confirm).getByText('On screen: 1 case (1 HTTP request).')).toBeTruthy();
    fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
    expect(gateway.requests('PUT', '/v1/admin/policy/tests')).toEqual([]);

    fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
    fireEvent.click(
      within(within(tests).getByRole('group', { name: 'Store these cases as the suite?' })).getByRole(
        'button',
        { name: 'Store the suite' },
      ),
    );
    expect(await within(tests).findByText(/Stored as version 4\./, undefined, WAIT)).toBeTruthy();
    expect(gateway.requests('PUT', '/v1/admin/policy/tests')[0].headers.get('If-Match')).toBe('"sha256:suite-3"');
  });

  it('Test resolves an ambiguous save by reading the stored suite, never by resending', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    expect(await within(tests).findByText(/No suite is stored beside the policy/, undefined, WAIT)).toBeTruthy();
    addExpectedCase(tests);
    // The write lands, but its answer never arrives.
    gateway.storeSuite = (_headers, body) => {
      gateway.suites.push({ version: 1, etag: '"sha256:suite-1"', suite: JSON.parse(body) });
      throw new TypeError('Failed to fetch');
    };

    fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
    const confirm = within(tests).getByRole('group', { name: 'Store these cases as the suite?' });
    expect(within(confirm).getByText(/No suite is stored: these cases become the first version/)).toBeTruthy();
    fireEvent.click(within(confirm).getByRole('button', { name: 'Store the suite' }));

    expect(await within(tests).findByText('Save not confirmed', undefined, WAIT)).toBeTruthy();
    const [sent] = gateway.requests('PUT', '/v1/admin/policy/tests');
    expect(sent.headers.get('If-None-Match')).toBe('*');
    expect(sent.headers.get('If-Match')).toBeNull();
    expect(
      (within(tests).getByRole('button', { name: 'Save as the stored suite' }) as HTMLButtonElement).disabled,
    ).toBe(true);
    fireEvent.click(within(tests).getByRole('button', { name: 'Check the stored suite' }));
    expect(await within(tests).findByText(/Your save was stored as version 1\./, undefined, WAIT)).toBeTruthy();
    expect(gateway.requests('PUT', '/v1/admin/policy/tests')).toHaveLength(1);
  });

  it('Test shows a suite too large to store as its own state', async () => {
    const gateway = fakeGateway();
    gateway.storeSuite = () => jsonResponse(413, { error: 'payload too large' });
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/No suite is stored beside the policy/, undefined, WAIT);
    addExpectedCase(tests);
    fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
    fireEvent.click(
      within(within(tests).getByRole('group', { name: 'Store these cases as the suite?' })).getByRole(
        'button',
        { name: 'Store the suite' },
      ),
    );
    expect(await within(tests).findByText(/larger than the gateway accepts/, undefined, WAIT)).toBeTruthy();
    expect(within(tests).queryByText('Save not confirmed')).toBeNull();
    expect(within(tests).queryByRole('button', { name: 'Check the stored suite' })).toBeNull();
  });

  it('Test without admin:policy:write can load and run the stored suite but not save it', async () => {
    const gateway = fakeGateway({ permissions: [READ, SIMULATE] });
    gateway.suites.push(storedSuite());
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
    const save = within(tests).getByRole('button', { name: 'Save as the stored suite' }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(within(tests).getByText('Storing the suite needs admin:policy:write.')).toBeTruthy();
    fireEvent.click(within(tests).getByRole('button', { name: 'Load the stored suite' }));
    expect(within(tests).getByRole('button', { name: /Edit case stored-case/ })).toBeTruthy();
    fireEvent.click(within(tests).getByRole('button', { name: 'Run the stored suite' }));
    await within(tests).findByText('Test report', undefined, WAIT);
    const [run] = gateway.requests('POST', '/v1/admin/policy/tests/runs');
    expect(JSON.parse(run.body ?? '{}').suite).toEqual({ source: 'stored', etag: '"sha256:suite-3"' });
    expect(gateway.requests('PUT', '/v1/admin/policy/tests')).toEqual([]);
  });

  it('Test runs the stored suite against the draft and names the stored version it ran', async () => {
    const gateway = fakeGateway();
    gateway.suites.push(storedSuite());
    gateway.testRun = () =>
      jsonResponse(200, {
        ...testReport('passed'),
        suite: {
          schema_version: 'policy-tests.v1',
          digest: 'sha256:suite-3',
          stored: { version: 3, etag: '"sha256:suite-3"' },
        },
      });
    renderStudio(gateway);
    await openDraft();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
    fireEvent.click(within(tests).getByRole('button', { name: 'Run the stored suite' }));
    await within(tests).findByText('Test report', undefined, WAIT);
    const [run] = gateway.requests('POST', '/v1/admin/policy/tests/runs');
    const body = JSON.parse(run.body ?? '{}');
    expect(body.suite).toEqual({ source: 'stored', etag: '"sha256:suite-3"' });
    expect(body.policy).toMatchObject({ id: 'billing-policy' });
    expect(body).not.toHaveProperty('suite.cases');
    expect(within(tests).getByText(/Ran the stored suite, version 3/)).toBeTruthy();
  });

  it('Test moves focus into each stored-suite confirmation and back to its opener on Cancel', async () => {
    const gateway = fakeGateway();
    gateway.suites.push(storedSuite());
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
    addExpectedCase(tests);

    const save = within(tests).getByRole('button', { name: 'Save as the stored suite' });
    save.focus();
    fireEvent.click(save);
    let confirm = within(tests).getByRole('group', { name: 'Store these cases as the suite?' });
    expect(document.activeElement).toBe(within(confirm).getByRole('button', { name: 'Store the suite' }));
    fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
    expect(within(tests).queryByRole('group', { name: 'Store these cases as the suite?' })).toBeNull();
    expect(document.activeElement).toBe(save);

    const load = within(tests).getByRole('button', { name: 'Load the stored suite' });
    load.focus();
    fireEvent.click(load);
    const ask = within(tests).getByRole('group', { name: 'Replace the cases on screen?' });
    expect(document.activeElement).toBe(
      within(ask).getByRole('button', { name: 'Replace them with the stored suite' }),
    );
    fireEvent.click(within(ask).getByRole('button', { name: 'Cancel' }));
    expect(document.activeElement).toBe(load);

    // Storing moves focus to the answer that replaces the confirmation.
    fireEvent.click(save);
    confirm = within(tests).getByRole('group', { name: 'Store these cases as the suite?' });
    fireEvent.click(within(confirm).getByRole('button', { name: 'Store the suite' }));
    await within(tests).findByText(/Stored as version 4\./, undefined, WAIT);
    await waitFor(
      () => expect(document.activeElement?.textContent).toMatch(/Stored as version 4\./),
      WAIT,
    );
  });

  it('Test compares case counts when the loaded suite was edited, and warns when it holds fewer cases', async () => {
    const gateway = fakeGateway();
    gateway.suites.push(storedSuite(3, ['one', 'two', 'three']));
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
    fireEvent.click(within(tests).getByRole('button', { name: 'Load the stored suite' }));
    fireEvent.click(within(tests).getByRole('button', { name: 'Remove case' }));
    fireEvent.click(within(tests).getByRole('button', { name: 'Remove case' }));

    fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
    const confirm = within(tests).getByRole('group', { name: 'Store these cases as the suite?' });
    expect(within(confirm).getByText(/which the cases on screen were loaded from and have been edited since/)).toBeTruthy();
    expect(within(confirm).getByText('Stored version 3: 3 cases (3 HTTP request).')).toBeTruthy();
    expect(within(confirm).getByText('On screen: 1 case (1 HTTP request).')).toBeTruthy();
    expect(
      within(confirm).getByText(
        'The cases on screen hold fewer cases than stored version 3: 1 instead of 3 in all, 1 instead of 3 HTTP request.',
      ),
    ).toBeTruthy();
  });

  it('Test treats a stored answer it cannot read as an unconfirmed save, not a refusal', async () => {
    const gateway = fakeGateway();
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/No suite is stored beside the policy/, undefined, WAIT);
    addExpectedCase(tests);
    // Stored, but answered without the version header.
    gateway.storeSuite = (_headers, body) => {
      const next = { version: 1, etag: '"sha256:suite-1"', suite: JSON.parse(body) };
      gateway.suites.push(next);
      return jsonResponse(201, next.suite, { ETag: next.etag });
    };

    fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
    fireEvent.click(
      within(within(tests).getByRole('group', { name: 'Store these cases as the suite?' })).getByRole(
        'button',
        { name: 'Store the suite' },
      ),
    );
    expect(await within(tests).findByText('Save not confirmed', undefined, WAIT)).toBeTruthy();
    expect(within(tests).queryByText('Suite not stored')).toBeNull();
    fireEvent.click(within(tests).getByRole('button', { name: 'Check the stored suite' }));
    expect(await within(tests).findByText(/Your save was stored as version 1\./, undefined, WAIT)).toBeTruthy();
    expect(gateway.requests('PUT', '/v1/admin/policy/tests')).toHaveLength(1);
  });

  it('Test resolves an unconfirmed save by version: not stored, stored under the same ETag, or changed', async () => {
    const outcomes: Array<{
      store: (gateway: ReturnType<typeof fakeGateway>, body: string) => void;
      expected: RegExp | string;
    }> = [
      // Nothing was written.
      { store: () => undefined, expected: /Your save was not stored: the stored suite is unchanged/ },
      // The same suite stored again is a new version under the same ETag.
      {
        store: (gateway, body) =>
          gateway.suites.push({ version: 4, etag: '"sha256:suite-3"', suite: JSON.parse(body) }),
        expected: /Your save was stored as version 4\./,
      },
      // Someone else stored another suite.
      {
        store: (gateway) => gateway.suites.push(storedSuite(4, ['theirs'])),
        expected: /The stored suite changed, possibly after your save.*version 4/,
      },
    ];
    for (const { store, expected } of outcomes) {
      const gateway = fakeGateway();
      gateway.suites.push(storedSuite());
      renderStudio(gateway);
      await studioLoaded();
      openView('Test');
      const tests = viewPanel('Test');
      await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
      addExpectedCase(tests);
      gateway.storeSuite = (_headers, body) => {
        store(gateway, body);
        throw new TypeError('Failed to fetch');
      };
      fireEvent.click(within(tests).getByRole('button', { name: 'Save as the stored suite' }));
      fireEvent.click(
        within(within(tests).getByRole('group', { name: 'Store these cases as the suite?' })).getByRole(
          'button',
          { name: 'Store the suite' },
        ),
      );
      await within(tests).findByText('Save not confirmed', undefined, WAIT);
      fireEvent.click(within(tests).getByRole('button', { name: 'Check the stored suite' }));
      expect(await within(tests).findByText(expected, undefined, WAIT)).toBeTruthy();
      expect(gateway.requests('PUT', '/v1/admin/policy/tests')).toHaveLength(1);
      cleanup();
    }
  });

  it('Test withdraws a stored-suite confirmation when the suite is read again', async () => {
    const gateway = fakeGateway();
    gateway.suites.push(storedSuite());
    renderStudio(gateway);
    await studioLoaded();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
    addExpectedCase(tests);
    fireEvent.click(within(tests).getByRole('button', { name: 'Load the stored suite' }));
    expect(within(tests).getByRole('group', { name: 'Replace the cases on screen?' })).toBeTruthy();

    // The read finds no suite: the confirmation goes, and nothing is stuck.
    gateway.suites.length = 0;
    fireEvent.click(within(tests).getByRole('button', { name: 'Read the stored suite again' }));
    await within(tests).findByText(/No suite is stored beside the policy/, undefined, WAIT);
    expect(within(tests).queryByRole('group', { name: 'Replace the cases on screen?' })).toBeNull();
    const save = within(tests).getByRole('button', { name: 'Save as the stored suite' }) as HTMLButtonElement;
    expect(save.disabled).toBe(false);
  });

  it('Test names the stored version a run is running, and marks its report stale once the stored suite changes', async () => {
    const gateway = fakeGateway();
    gateway.suites.push(storedSuite());
    let answer: (response: Response) => void = () => undefined;
    gateway.testRun = () =>
      new Promise<Response>((resolve) => {
        answer = resolve;
      }) as unknown as Response;
    renderStudio(gateway);
    await openDraft();
    openView('Test');
    const tests = viewPanel('Test');
    await within(tests).findByText(/Stored suite: version 3/, undefined, WAIT);
    fireEvent.click(within(tests).getByRole('button', { name: 'Run the stored suite' }));
    expect(await within(tests).findByText('Running stored suite version 3.', undefined, WAIT)).toBeTruthy();
    expect(within(tests).queryByText(/Running 0 cases/)).toBeNull();
    answer(
      jsonResponse(200, {
        ...testReport('passed'),
        suite: {
          schema_version: 'policy-tests.v1',
          digest: 'sha256:suite-3',
          stored: { version: 3, etag: '"sha256:suite-3"' },
        },
      }),
    );
    await within(tests).findByText('Test report', undefined, WAIT);
    expect(within(tests).queryByText(/changed since this run/)).toBeNull();

    gateway.suites.push(storedSuite(4, ['theirs']));
    fireEvent.click(within(tests).getByRole('button', { name: 'Read the stored suite again' }));
    await within(tests).findByText(/Stored suite: version 4/, undefined, WAIT);
    expect(within(tests).getByText(/changed since this run/)).toBeTruthy();
  });

  it('Optimize applies an analyzer patch to the open draft as an unsaved edit and marks the analysis stale', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    gateway.analysis = () => patchedAnalysis('"sha256:candidate-text"', 'narrowing', [DELETE_WATCH]);
    renderStudio(gateway);
    await openDraft();
    openView('Optimize');
    const optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    fireEvent.click(
      await within(optimize).findByRole(
        'button',
        { name: 'Review the advisory change for broad_unconstrained_shadow at /rules/0' },
        WAIT,
      ),
    );
    const review = within(optimize).getByRole('group', { name: 'Apply this advisory change?' });
    expect(within(review).getByText('Delete rule #1 (id watch-billing)')).toBeTruthy();
    expect(within(review).getByText(/narrowing/)).toBeTruthy();
    const before = gateway.log.length;
    fireEvent.click(within(review).getByRole('button', { name: 'Apply to the draft' }));

    expect(await within(optimize).findByText(/Applied to the draft as an unsaved edit/, undefined, WAIT)).toBeTruthy();
    expect(screen.getByText('Unsaved edits', { selector: '.result-count' })).toBeTruthy();
    expect(within(optimize).getByText(/changed after this analysis/)).toBeTruthy();
    expect(within(optimize).queryByRole('button', { name: /Review the advisory change/ })).toBeNull();
    // Nothing was written: no draft save, no publication, no suppression.
    expect(
      gateway.log.slice(before).filter((entry) => entry.path !== '/v1/admin/policy/validate'),
    ).toEqual([]);
    openView('Edit');
    fireEvent.click(screen.getByRole('tab', { name: /^Source/ }));
    const source = screen.getByLabelText('Policy document (JSON)') as HTMLTextAreaElement;
    // The whole draft text is re-serialized, as the structured editors do.
    expect(source.value).toBe(JSON.stringify({ ...draftPolicy(), rules: [] }, null, 2));
  });

  it('Optimize confirms before applying an expanding or unknown-effect patch', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    gateway.analysis = () => patchedAnalysis('"sha256:candidate-text"', 'expanding', [DELETE_WATCH]);
    renderStudio(gateway);
    await openDraft();
    openView('Optimize');
    const optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    fireEvent.click(
      await within(optimize).findByRole('button', { name: /Review the advisory change/ }, WAIT),
    );
    const review = within(optimize).getByRole('group', { name: 'Apply this advisory change?' });
    expect(within(review).getByText(/may let through requests the draft denies today/)).toBeTruthy();
    expect(within(review).queryByRole('button', { name: 'Apply to the draft' })).toBeNull();
    fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
    expect(screen.getByText('Draft saved', { selector: '.result-count' })).toBeTruthy();

    fireEvent.click(within(optimize).getByRole('button', { name: /Review the advisory change/ }));
    fireEvent.click(
      within(within(optimize).getByRole('group', { name: 'Apply this advisory change?' })).getByRole(
        'button',
        { name: 'Apply to the draft, accepting the expanding effect' },
      ),
    );
    expect(await screen.findByText('Unsaved edits', { selector: '.result-count' }, WAIT)).toBeTruthy();
  });

  it('Optimize moves focus into an advisory change review and back to its opener on Cancel', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    gateway.analysis = () => patchedAnalysis('"sha256:candidate-text"', 'narrowing', [DELETE_WATCH]);
    renderStudio(gateway);
    await openDraft();
    openView('Optimize');
    const optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    const opener = await within(optimize).findByRole(
      'button',
      { name: /Review the advisory change/ },
      WAIT,
    );
    opener.focus();
    fireEvent.click(opener);
    const review = within(optimize).getByRole('group', { name: 'Apply this advisory change?' });
    expect(document.activeElement).toBe(within(review).getByRole('button', { name: 'Apply to the draft' }));
    fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
    expect(document.activeElement).toBe(
      within(optimize).getByRole('button', { name: /Review the advisory change/ }),
    );
  });

  it('Optimize starts a draft from the live policy with the patch, pinned to the live ETag, and changes nothing live', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    gateway.analysis = () => patchedAnalysis(LIVE_ETAG, 'narrowing', [DELETE_WATCH]);
    renderStudio(gateway);
    await studioLoaded();
    openView('Optimize');
    const optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    fireEvent.click(
      await within(optimize).findByRole('button', { name: /Review the advisory change/ }, WAIT),
    );
    const review = within(optimize).getByRole('group', { name: 'Apply this advisory change?' });
    expect(within(review).queryByRole('button', { name: 'Apply to the draft' })).toBeNull();
    fireEvent.click(within(review).getByRole('button', { name: 'Start a draft with this change' }));

    expect(await screen.findByText('Draft created', undefined, WAIT)).toBeTruthy();
    const [created] = gateway.requests('POST', '/v1/admin/policy/drafts');
    expect(created.headers.get('If-Match')).toBe(LIVE_ETAG);
    const policy = JSON.parse(created.body ?? '{}').policy as Record<string, unknown>;
    expect(policy.rules).toEqual([]);
    expect(policy.id).toBe('billing-policy');
    expect(gateway.log.filter((entry) => entry.method === 'PUT' || entry.method === 'PATCH')).toEqual([]);
    expect(gateway.requests('POST', `/v1/admin/policy/drafts/${DRAFT_ID}/publish`)).toEqual([]);
  });

  it('Optimize judges the new draft once a draft is started from a live analysis, so the patch is not offered again', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    gateway.analysis = () => patchedAnalysis(LIVE_ETAG, 'narrowing', [DELETE_WATCH]);
    renderStudio(gateway);
    await openDraft();
    openView('Optimize');
    fireEvent.click(screen.getByRole('radio', { name: /The live policy/ }));
    const optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    fireEvent.click(
      await within(optimize).findByRole('button', { name: /Review the advisory change/ }, WAIT),
    );
    fireEvent.click(
      within(within(optimize).getByRole('group', { name: 'Apply this advisory change?' })).getByRole(
        'button',
        { name: 'Start a draft with this change' },
      ),
    );
    expect(await screen.findByText('Draft created', undefined, WAIT)).toBeTruthy();
    await waitFor(
      () =>
        expect((screen.getByRole('radio', { name: /The open draft/ }) as HTMLInputElement).checked).toBe(true),
      WAIT,
    );
    expect(within(viewPanel('Optimize')).getByText(/changed after this analysis/)).toBeTruthy();
    expect(within(viewPanel('Optimize')).queryByRole('button', { name: /Review the advisory change/ })).toBeNull();
    expect(gateway.requests('POST', '/v1/admin/policy/drafts')).toHaveLength(1);
  });

  it('Optimize does not start a draft from a patch while the open draft has unsaved edits', async () => {
    const gateway = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    gateway.analysis = () => patchedAnalysis(LIVE_ETAG, 'narrowing', [DELETE_WATCH]);
    renderStudio(gateway);
    await openDraft();
    fireEvent.change(screen.getByLabelText('Policy id'), { target: { value: 'unsaved-id' } });
    openView('Optimize');
    fireEvent.click(screen.getByRole('radio', { name: /The live policy/ }));
    const optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    fireEvent.click(
      await within(optimize).findByRole('button', { name: /Review the advisory change/ }, WAIT),
    );
    const review = within(optimize).getByRole('group', { name: 'Apply this advisory change?' });
    const start = within(review).getByRole('button', { name: 'Start a draft with this change' }) as HTMLButtonElement;
    expect(start.disabled).toBe(true);
    expect(within(review).getByText('Save or discard the edits in the open draft first.')).toBeTruthy();
    fireEvent.click(start);
    expect(gateway.requests('POST', '/v1/admin/policy/drafts')).toEqual([]);
    expect(screen.getByText('Unsaved edits', { selector: '.result-count' })).toBeTruthy();
  });

  it('Optimize offers no apply for a stale analysis, a mismatched applies_to_etag or a draft the session cannot edit', async () => {
    // A live analysis whose patch names another revision than the live one.
    const mismatched = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    mismatched.analysis = () => patchedAnalysis('"sha256:live-0"', 'narrowing', [DELETE_WATCH]);
    renderStudio(mismatched);
    await studioLoaded();
    openView('Optimize');
    let optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    expect(await within(optimize).findByText('broad_unconstrained_shadow', undefined, WAIT)).toBeTruthy();
    expect(within(optimize).queryByRole('button', { name: /Review the advisory change/ })).toBeNull();
    expect(within(optimize).getByText(/names another revision than the one on screen/)).toBeTruthy();
    cleanup();

    // A draft analysis made stale by an edit.
    const stale = fakeGateway({ permissions: [READ, WRITE, SIMULATE, ANALYZE] });
    stale.analysis = () => patchedAnalysis('"sha256:candidate-text"', 'narrowing', [DELETE_WATCH]);
    renderStudio(stale);
    await openDraft();
    openView('Optimize');
    optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    await within(optimize).findByRole('button', { name: /Review the advisory change/ }, WAIT);
    // Judging the live policy instead leaves the draft's analysis stale.
    fireEvent.click(screen.getByRole('radio', { name: /The live policy/ }));
    expect(within(optimize).getByText(/changed after this analysis/)).toBeTruthy();
    expect(within(optimize).queryByRole('button', { name: /Review the advisory change/ })).toBeNull();
    cleanup();

    // A session that cannot write drafts.
    const reader = fakeGateway({ permissions: [READ, SIMULATE, ANALYZE] });
    reader.analysis = () => patchedAnalysis(LIVE_ETAG, 'narrowing', [DELETE_WATCH]);
    renderStudio(reader);
    await studioLoaded();
    openView('Optimize');
    optimize = viewPanel('Optimize');
    fireEvent.click(within(optimize).getByRole('button', { name: 'Run analysis' }));
    expect(await within(optimize).findByText('broad_unconstrained_shadow', undefined, WAIT)).toBeTruthy();
    expect(within(optimize).queryByRole('button', { name: /Review the advisory change/ })).toBeNull();
    expect(within(optimize).getByText(/Opening it in a draft needs admin:policy:write/)).toBeTruthy();
  });
});

type LoggedRequest = {
  method: string;
  path: string;
  headers: Headers;
  body: string | null;
};

function fakeGateway({ permissions = [READ, WRITE, SIMULATE] }: { permissions?: string[] } = {}) {
  const gateway = {
    live: { policy: draftPolicy() as Record<string, unknown>, etag: LIVE_ETAG },
    suppression: null as Record<string, unknown> | null,
    // The stored suite, newest version last; empty when none is stored.
    suites: [] as Array<{ version: number; etag: string; suite: unknown }>,
    analysis: (): Record<string, unknown> => analysisReport(gateway.suppression),
    storeSuite: (_headers: Headers, _body: string): Response | null => null,
    log: [] as LoggedRequest[],
    failures: [] as Array<{ method: string; path: string; error: Error }>,
    validate: (_source: string): Response => jsonResponse(200, validInspection()),
    simulation: (body: string): Response => jsonResponse(200, simulationResult(body)),
    testRun: (): Response => jsonResponse(200, testReport('passed')),
      evidence: (): Response => jsonResponse(503, { reason: 'policy_evidence_audit_unavailable' }),
    evidenceRuns: (): Response | Promise<Response> => runList([]),
    attestation: (_body: string | null): Response => refusal(409),
    evidenceRun: (_id: string): Response =>
      jsonResponse(404, { error: 'policy evidence run not found', reason: 'policy_evidence_run_not_found' }),
    requests(method: string, path: string) {
      return gateway.log.filter((request) => request.method === method && request.path === path);
    },
    failNext(method: string, path: string, error: Error) {
      gateway.failures.push({ method, path, error });
    },
    fetch: vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? init.body : null;
      const headers = new Headers(init?.headers);
      gateway.log.push({ method, path: url.pathname, headers, body });
      const failure = gateway.failures.findIndex(
        (entry) => entry.method === method && entry.path === url.pathname,
      );
      if (failure >= 0) {
        const [{ error }] = gateway.failures.splice(failure, 1);
        return Promise.reject(error);
      }
      return Promise.resolve(gateway.answer(method, url.pathname, body, headers));
    }),
    answer(method: string, path: string, body: string | null, headers = new Headers()): Response | Promise<Response> {
      if (path === '/v1/admin/capabilities') {
        return jsonResponse(200, { permissions });
      }
      if (path === '/v1/admin/policy/tests') {
        const stored = gateway.suites.at(-1);
        if (method === 'GET') {
          return stored === undefined
            ? jsonResponse(404, { error: 'no policy test suite is stored', reason: 'policy_tests_not_found' })
            : suiteResponse(200, stored);
        }
        const answered = gateway.storeSuite(headers, body ?? '');
        if (answered !== null) return answered;
        const ifMatch = headers.get('If-Match');
        const ifNoneMatch = headers.get('If-None-Match');
        if ((ifMatch === null) === (ifNoneMatch === null)) {
          return jsonResponse(428, { reason: 'policy_tests_precondition_required' });
        }
        if (ifNoneMatch !== null && stored !== undefined) {
          return jsonResponse(412, { reason: 'policy_tests_exist' });
        }
        if (ifMatch !== null && ifMatch !== stored?.etag) {
          return jsonResponse(412, { reason: 'policy_tests_etag_mismatch' });
        }
        const version = (stored?.version ?? 0) + 1;
        const next = { version, etag: `"sha256:suite-${version}"`, suite: JSON.parse(body ?? '{}') };
        gateway.suites.push(next);
        return suiteResponse(stored === undefined ? 201 : 200, next);
      }
      if (path === '/v1/admin/policy/drafts' && method === 'POST') {
        const policy = JSON.parse(body ?? '{}').policy as Record<string, unknown>;
        return jsonResponse(
          201,
          { ...draftView(), draft_id: `pd_${'d'.repeat(32)}`, policy },
          { ETag: '"sha256:draft-new"' },
        );
      }
      if (path === '/v1/admin/policy' && method === 'GET') {
        return jsonResponse(200, gateway.live.policy, {
          ETag: gateway.live.etag,
          'X-GreenGateway-Policy-Write': String(permissions.includes('admin:policy:write')),
        });
      }
      if (path === '/v1/admin/policy/validate') {
        return gateway.validate(body ?? '');
      }
      if (path === '/v1/admin/policy/simulations') {
        return gateway.simulation(body ?? '{}');
      }
      if (path === '/v1/admin/policy/tests/runs') {
        return gateway.testRun();
      }
      if (path === '/v1/admin/policy/evidence' && method === 'POST') {
        return gateway.evidence();
      }
      if (path === '/v1/admin/policy/evidence' && method === 'GET') {
        return gateway.evidenceRuns();
      }
      if (path.endsWith('/attestation') && method === 'POST') {
        return gateway.attestation(body);
      }
      if (path.startsWith('/v1/admin/policy/evidence/') && method === 'GET') {
        return gateway.evidenceRun(path.slice('/v1/admin/policy/evidence/'.length));
      }
      if (path === '/v1/admin/policy/replays' && method === 'POST') {
        return jsonResponse(202, replayJob('queued'));
      }
      if (path === `/v1/admin/policy/replays/${JOB_ID}`) {
        if (method === 'DELETE') {
          return new Response(null, { status: 204 });
        }
        return jsonResponse(200, replayJob('completed_incomplete'));
      }
      if (path === '/v1/admin/policy/drafts' && method === 'GET') {
        const { policy: _policy, ...summary } = draftView();
        return jsonResponse(200, {
          drafts: [summary],
          limits: {
            ttl_seconds: 86400,
            max_drafts_per_owner: 8,
            max_drafts: 128,
            max_candidate_bytes: 1048576,
          },
        });
      }
      if (path === `/v1/admin/policy/drafts/${DRAFT_ID}` && method === 'GET') {
        return jsonResponse(200, draftView(), { ETag: '"sha256:draft-r1"' });
      }
      if (path === '/v1/admin/policy/analyses' && method === 'POST') {
        const report = gateway.analysis();
        if (JSON.parse(body ?? '{}').replay_job_id === JOB_ID) {
          return jsonResponse(200, { ...report, observed_replay: {
            proof_basis: 'bounded_replay', complete: false, result_digest: SNAPSHOT_DIGEST,
            window: { from: '2026-11-01T00:00:00Z', to: '2026-11-02T00:00:00Z' },
            cutoff: { high_water: 10, selected_records: 10 }, max_records: 3, scanned: 3, replayable: 3,
            limitations: ['scan_truncated'], not_replayed: ['authentication', 'upstream'],
            coverage: [
              { projection: 'as_authored', lane: 'http', records: 3, compared: 2, indeterminate: 1, unsupported_context: 0 },
              { projection: 'as_authored', lane: 'tool', records: 0, compared: 0, indeterminate: 0, unsupported_context: 0 },
            ],
            findings: [{ projection: 'as_authored', lane: 'http', code: 'newly_forwarded', count: 2 }],
          } });
        }
        return jsonResponse(200, report);
      }
      if (path === '/v1/admin/policy/analyses/suppressions' && method === 'GET') {
        return jsonResponse(200, {
          suppressions: gateway.suppression === null ? [] : [gateway.suppression],
          limits: { max_suppressions: 256, max_ttl_seconds: 7776000, max_reason_bytes: 512 },
        });
      }
      if (path === '/v1/admin/policy/analyses/suppressions' && method === 'POST') {
        const request = JSON.parse(body ?? '{}') as Record<string, unknown>;
        gateway.suppression = suppressionRecord('active', String(request.reason));
        return jsonResponse(201, gateway.suppression, { ETag: '"sha256:suppression-r1"' });
      }
      if (path === `/v1/admin/policy/analyses/suppressions/${SUPPRESSION_ID}` && method === 'DELETE') {
        gateway.suppression = {
          ...suppressionRecord('withdrawn', String(gateway.suppression?.reason ?? '')),
          withdrawn_at: '2026-10-28T11:00:00Z',
        };
        return jsonResponse(200, gateway.suppression);
      }
      return jsonResponse(405, { error: 'unexpected' });
    },
  };
  return gateway;
}

function suppressionRecord(state: 'active' | 'withdrawn', reason: string): Record<string, unknown> {
  return {
    suppression_id: SUPPRESSION_ID,
    etag: state === 'active' ? '"sha256:suppression-r1"' : '"sha256:suppression-r2"',
    revision: state === 'active' ? 1 : 2,
    state,
    fingerprint: FINGERPRINT,
    code: 'rule_shadowed',
    reason,
    created_by: { subject: 'reviewer' },
    created_at: '2026-10-28T10:30:00Z',
    expires_at: '2026-11-27T23:59:59Z',
    binding: {
      policy_etag: LIVE_ETAG,
      policy_semantic_digest: null,
      resource_snapshot_digest: SNAPSHOT_DIGEST,
    },
  };
}

function analysisReport(suppression: Record<string, unknown> | null) {
  const state =
    suppression === null
      ? null
      : suppression.state === 'active'
        ? { state: 'suppressed', suppression_id: SUPPRESSION_ID }
        : { state: 'suppression_expired', suppression_id: SUPPRESSION_ID };
  return {
    schema_version: 'policy-analysis-results.v1',
    mode: 'structural',
    request_digest: 'sha256:request',
    base: { source: 'active', etag: LIVE_ETAG },
    analyzed: { source: 'active', etag: LIVE_ETAG },
    resources: { mcp_alias_paths: 0 },
    resource_snapshot: { schema_version: '1.0.0', digest: SNAPSHOT_DIGEST, complete: true },
    complete: true,
    limitations: [],
    suppressions: { available: true, records: suppression === null ? 0 : 1 },
    summary: {
      findings: 1,
      by_suppression_state: {
        suppressed: state?.state === 'suppressed' ? 1 : 0,
        suppression_expired: state?.state === 'suppression_expired' ? 1 : 0,
        suppression_mismatched: 0,
      },
    },
    findings: [
      {
        code: 'rule_shadowed',
        fingerprint: FINGERPRINT,
        severity: 'high',
        proof_basis: 'proven',
        element: { section: 'rules', pointer: '/rules/1', position: 1, id: 'deny-admin' },
        rationale: 'an earlier, less restrictive enabled rule matches every request this rule matches',
        remediation: 'move the rule before the less restrictive rule that covers it',
        patch: { access_effect: 'narrowing' },
        suppression: state,
      },
    ],
  };
}

function draftView() {
  return {
    draft_id: DRAFT_ID,
    revision: 1,
    state: 'open',
    base_etag: LIVE_ETAG,
    candidate_etag: '"sha256:candidate-1"',
    published_etag: null,
    created_at: '2026-10-28T10:00:00Z',
    updated_at: '2026-10-28T10:05:00Z',
    expires_at: '2026-10-29T10:05:00Z',
    policy: draftPolicy(),
  };
}

function draftPolicy() {
  return {
    schema_version: '1.0.0',
    id: 'billing-policy',
    default_action: 'deny',
    enforcement_mode: 'enforce',
    roles: { support: { permissions: ['billing:read'] } },
    routes: [
      { id: 'billing', methods: ['GET'], path_prefix: '/billing/', permission: 'billing:read' },
    ],
    rules: [
      {
        id: 'watch-billing',
        methods: ['GET'],
        path: '/billing/{id}',
        principal: { roles: [], issuers: [], auth_methods: [], principal_ids: [] },
        action: 'shadow',
      },
    ],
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

function simulationResult(requestBody: string) {
  const request = JSON.parse(requestBody) as {
    cases: Array<{ id: string; kind: string; request?: { target?: { kind: string } } }>;
  };
  const http = (overrides: Record<string, unknown>) => ({
    lane: 'http',
    complete: true,
    reason: 'matched_rule',
    observation: null,
    ...overrides,
  });
  return {
    schema_version: 'policy-simulation-results.v1',
    mode: 'synthetic',
    request_digest: 'sha256:request',
    evaluator: { http_semantics_version: 'gg-http-alias-v1', gateway_version: '1.0.1' },
    base: { source: 'active', etag: LIVE_ETAG },
    candidate: { source: 'inline', etag: '"sha256:candidate-text"' },
    trace: { level: 'matched', max_stages: 4096, stages_truncated: false },
    projections: ['as_authored', 'enforce_all_shadow'],
    not_evaluated: ['authentication', 'csrf', 'rate_capacity'],
    summary: {
      cases: request.cases.length,
      projections: {
        as_authored: counts({ would_forward: request.cases.length, shadowed: request.cases.length, changed_from_base: request.cases.length }),
        enforce_all_shadow: counts({ would_block: request.cases.length, changed_from_base: request.cases.length }),
      },
      projection_changed: request.cases.length,
    },
    cases: request.cases.map((entry, index) => ({
      id: entry.id,
      pointer: `/cases/${index}`,
      kind: entry.kind,
      ...(entry.request?.target?.kind === 'gateway_routing'
        ? {
            routing: {
              target: 'proxy_dispatch',
              route_id: 'billing-api',
              route_host: null,
              route_path_prefix: '/billing',
            },
          }
        : {}),
      results: [
        {
          projection: 'as_authored',
          base: http({
            logical: 'allow',
            enforcement: 'not_applicable',
            effective_action: 'would_forward',
            matched: { kind: 'route', position: 0, id: 'billing', permission: 'billing:read', permission_granted: true },
          }),
          changed: true,
          candidate: http({
            logical: 'deny',
            enforcement: 'shadowed',
            effective_action: 'would_forward',
            matched: { kind: 'rule', position: 0, id: 'watch-billing', action: 'shadow' },
          }),
        },
        {
          projection: 'enforce_all_shadow',
          base: http({
            logical: 'allow',
            enforcement: 'not_applicable',
            effective_action: 'would_forward',
            matched: { kind: 'route', position: 0, id: 'billing', permission: 'billing:read', permission_granted: true },
          }),
          changed: true,
          candidate: http({
            logical: 'deny',
            enforcement: 'enforced',
            effective_action: 'would_block',
            matched: { kind: 'rule', position: 0, id: 'watch-billing', action: 'deny' },
          }),
        },
      ],
      projection_changed: true,
    })),
  };
}

function counts(overrides: Record<string, number>) {
  return {
    would_forward: 0,
    would_block: 0,
    unknown: 0,
    shadowed: 0,
    rate_override: 0,
    no_rate_override: 0,
    rate_unknown: 0,
    ...overrides,
  };
}

function testReport(status: string) {
  return {
    schema_version: 'policy-test-results.v1',
    status,
    mode: 'test',
    suite: { schema_version: 'policy-tests.v1', digest: 'sha256:suite' },
    policy: { source: 'inline_candidate', etag: '"sha256:candidate-text"' },
    gateway_version: '1.0.1',
    not_evaluated: ['authentication', 'csrf'],
    summary: { total: 1, passed: 1, failed: 0, incomplete: 0, errors: 0 },
    cases: [
      {
        id: 'case-1',
        pointer: '/cases/0',
        kind: 'http',
        status: 'passed',
        expected: { logical: 'deny', effect: 'observe' },
        actual: { logical: 'deny', effect: 'observe', reason: 'matched_rule', complete: true, limitation: null },
        mismatches: [],
      },
    ],
  };
}

function replayJob(state: 'queued' | 'completed_incomplete') {
  const finished = state === 'completed_incomplete';
  const lane = {
    replayable: 0,
    decided: 0,
    indeterminate: 0,
    refused: 0,
    outcomes: [],
    limitations: {},
    refusals: {},
    egress_not_replayed: 0,
  };
  return {
    schema_version: 'policy-replay-job.v1',
    job_id: JOB_ID,
    state,
    cancel_requested: false,
    created_at: '2026-10-28T10:00:00Z',
    started_at: null,
    finished_at: finished ? '2026-10-28T10:00:02Z' : null,
    result_expires_at: null,
    request_digest: 'sha256:request',
    base: { source: 'active', etag: LIVE_ETAG, ...(finished ? { current: false } : {}) },
    candidate: { source: 'inline', etag: '"sha256:candidate-text"' },
    resource_freshness: finished
      ? { status: 'stale', reasons: ['tools_changed', 'resource_snapshot_incomplete'] }
      : { status: 'current', reasons: [] },
    window: { from: '2026-10-27T10:00:00Z', to: '2026-10-28T10:00:00Z' },
    cutoff: { high_water: 12, selected_records: 2 },
    limits: { max_records: 500, deadline_ms: 60000 },
    progress: { scanned_records: finished ? 2 : 0, selected_records: 2 },
    ...(finished
      ? {
          result_digest: 'sha256:result',
          result: {
            schema_version: 'policy-replay-results.v1',
            mode: 'historical_replay',
            complete: false,
            limitations: ['no_data'],
            source: {
              kind: 'standalone_audit_log',
              window: { from: '2026-10-27T10:00:00Z', to: '2026-10-28T10:00:00Z' },
              high_water: 12,
              max_records: 500,
            },
            records: {
              selected: 2,
              scanned: 2,
              replayable: 0,
              duplicate: 0,
              not_policy_evaluated: 2,
              unsupported: 0,
              malformed: 0,
              not_request_record: 0,
              unreadable: 0,
              oversized: 0,
              by_code: { not_policy_evaluated: 2 },
            },
            replayed: {
              total: 0,
              http: lane,
              rate: { no_override: 0, override: 0, indeterminate: 0, refused: 0, limitations: {}, refusals: {} },
              tool: lane,
            },
            not_replayed: ['authentication', 'egress'],
          },
        }
      : {}),
  };
}

function suiteResponse(status: number, stored: { version: number; etag: string; suite: unknown }): Response {
  return jsonResponse(status, stored.suite, {
    ETag: stored.etag,
    'X-GreenGateway-Policy-Tests-Version': String(stored.version),
    'Cache-Control': 'private, no-store',
  });
}

function storedSuite(version = 3, ids = ['stored-case']) {
  return {
    version,
    etag: `"sha256:suite-${version}"`,
    suite: {
      schema_version: 'policy-tests.v1',
      cases: ids.map((id) => ({
        id,
        kind: 'http',
        request: { method: 'GET', path: '/billing/1' },
        expect: { logical: 'deny' },
      })),
    },
  };
}

// An analysis whose one finding carries an advisory patch over `etag`.
function patchedAnalysis(etag: string, accessEffect: string, edits: unknown[]) {
  const report = analysisReport(null);
  return {
    ...report,
    analyzed: { source: 'active', etag },
    findings: [
      {
        ...report.findings[0],
        code: 'broad_unconstrained_shadow',
        element: { section: 'rules', pointer: '/rules/0', position: 0, id: 'watch-billing' },
        patch: { format: 'policy-simulation.v1/edits', applies_to_etag: etag, access_effect: accessEffect, edits },
      },
    ],
  };
}

const DELETE_WATCH = { op: 'delete', section: 'rules', position: 0, expect_id: 'watch-billing' };

// Add a case and give it an expectation, in the Test view.
function addExpectedCase(tests: HTMLElement) {
  fireEvent.click(within(tests).getByRole('button', { name: 'Add case' }));
  const expectations = within(tests).getAllByLabelText('Expected decision');
  fireEvent.change(expectations[expectations.length - 1], { target: { value: 'allow' } });
}

function storedRun(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    run_id: RUN_ID,
    candidate_kind: 'publication',
    publication_version: 7,
    policy_etag: RUN_ETAG,
    report_digest: RUN_DIGEST,
    completeness: 'complete',
    sections: { tests: false, simulation: false, analysis: false, replay: false },
    package_bytes: 1234,
    created_at: '2026-12-01T10:00:00Z',
    expires_at: RUN_EXPIRES,
    ...overrides,
  };
}

function runList(runs: unknown[], ttlSeconds = 3600): Response {
  return jsonResponse(200, {
    runs,
    limits: { ttl_seconds: ttlSeconds, max_evidence_runs_per_owner: 8, max_evidence_runs: 32 },
  });
}

function refusal(status: number): Response {
  return jsonResponse(status, { error: 'private upstream text', reason: 'private upstream text' });
}

function publicationPackage(): string {
  return JSON.stringify({
    schema_version: 'policy-evidence.v1',
    manifest: [{ name: 'report', digest: RUN_DIGEST }],
    report: {
      schema_version: 'policy-evidence-report.v1', candidate_kind: 'publication',
      publication: { version: 7 }, completeness: 'complete', limitations: [],
      trust: { signed: false, statement: 'This package is unsigned.' },
    },
    report_markdown: `# Evidence\n\n${STORED_CANARY}`,
  });
}

function packageResponse(source: string, { run = true }: { run?: boolean } = {}): Response {
  return new Response(source, { headers: {
    'content-type': 'application/vnd.greengateway.policy-evidence+json',
    'x-greengateway-policy-evidence-completeness': 'complete',
    'x-greengateway-policy-evidence-candidate-kind': 'publication',
    'x-greengateway-policy-evidence-digest': RUN_DIGEST,
    ...(run ? {
      'x-greengateway-policy-evidence-run-id': RUN_ID,
      'x-greengateway-policy-evidence-run-expires-at': RUN_EXPIRES,
    } : {}),
  } });
}

const SIGNING_KEY = `sha256:${'c'.repeat(64)}`;

function attestationResponse(source: string, predicate: Record<string, unknown> = {}): Response {
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    predicate: {
      package: { size: new TextEncoder().encode(source).length, manifest: [{ name: 'report', digest: RUN_DIGEST }] },
      completeness: 'complete',
      signer: { algorithm: 'ed25519', key_id: SIGNING_KEY },
      signed_at: '2026-12-01T10:05:00Z',
      limitation: SIGNATURE_LIMITATION,
      ...predicate,
    },
  };
  return new Response(JSON.stringify({
    payloadType: 'application/vnd.in-toto+json',
    payload: btoa(JSON.stringify(statement)),
    signatures: [{ keyid: SIGNING_KEY, sig: 'c2ln' }],
  }), { headers: { 'content-type': 'application/vnd.dsse.envelope.v1+json' } });
}

function stubBlobUrls() {
  const createObjectURL = vi.fn((_blob: Blob) => 'blob:package');
  vi.stubGlobal('URL', class extends URL {
    static createObjectURL = createObjectURL;
    static revokeObjectURL = vi.fn();
  });
  return createObjectURL;
}

function generatePublication() {
  const panel = viewPanel('Evidence');
  fireEvent.change(within(panel).getByLabelText('Version from policy history'), { target: { value: '7' } });
  fireEvent.click(within(panel).getByRole('button', { name: 'Generate evidence package' }));
}

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function renderStudio(gateway: ReturnType<typeof fakeGateway>) {
  vi.stubGlobal('fetch', gateway.fetch);
  render(
    <MemoryRouter initialEntries={['/policy/studio']}>
      <Routes>
        <Route path="/policy/studio" element={<PolicyStudioView />} />
        <Route path="/rules" element={<p>Rulebase page</p>} />
      </Routes>
    </MemoryRouter>,
  );
}

async function studioLoaded() {
  await screen.findByRole('button', { name: `Open draft ${DRAFT_ID}` }, WAIT);
  await waitFor(
    () => expect(screen.queryByText('Loading the live policy and your drafts')).toBeNull(),
    WAIT,
  );
  screen.getByRole('tablist', { name: 'Policy Studio views' });
}

async function openDraft() {
  fireEvent.click(await screen.findByRole('button', { name: `Open draft ${DRAFT_ID}` }, WAIT));
  await screen.findByRole('tablist', { name: 'Policy sections' }, WAIT);
}

function openView(name: string) {
  fireEvent.click(screen.getByRole('tab', { name }));
}

function viewPanel(name: string): HTMLElement {
  return screen.getByRole('tabpanel', { name });
}
