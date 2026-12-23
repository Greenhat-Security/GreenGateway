import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { clearMemoryToken, setMemoryToken } from '../lib/auth';
import {
  readBundleFiles,
  type ConfigDiff,
  type ConfigPlan,
  type ConfigState,
  type RevisionRecord,
  type SetupActions,
  type SetupStatus,
} from '../lib/setup';
import { SetupCenterView } from './SetupCenterView';

const DIGEST = `sha256:${'a'.repeat(64)}`;
const RISK = 'risk.policy_broadened';

describe('SetupCenterView', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'URL',
      class extends URL {
        static createObjectURL = vi.fn((_blob: Blob) => 'blob:file');
        static revokeObjectURL = vi.fn();
      },
    );
  });

  afterEach(() => {
    cleanup();
    clearMemoryToken();
    vi.unstubAllGlobals();
  });

  it('shows the checklist and offers no change the gateway does not offer', async () => {
    const gateway = fakeGateway({
      status: setupStatus('environment', {}),
      state: { sourceMode: 'environment', bundle: null, drift: null, ledger: null, settings: [{ setting: 'UPSTREAM_ROUTES', source: 'environment' }] },
      revisions: [],
    });
    renderView(gateway);

    const checks = await screen.findByRole('list', { name: 'Readiness checks' });
    expect(within(checks).getByText('Sign-in is required')).toBeTruthy();
    const row = screen.getByText('UPSTREAM_ROUTES').closest('tr');
    expect(row?.textContent).toContain('The process environment');
    expect(within(checks).getByText('Set CSRF_ENABLED=true.')).toBeTruthy();
    expect(within(checks).getByText('Not checked')).toBeTruthy();
    expect(within(checks).getByText('new_check')).toBeTruthy();
    expect(screen.getByText('2 checks need attention before production.')).toBeTruthy();
    expect(screen.getByText('Process environment')).toBeTruthy();
    expect(screen.queryByLabelText(/Bundle files/)).toBeNull();
    expect(screen.queryByRole('button', { name: 'Export' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Revisions' })).toBeNull();
  });

  it('says when the mounted bundle is no longer the served one', async () => {
    const status = setupStatus('bundle', { validate: true, export: true });
    const gateway = fakeGateway({
      status: {
        ...status,
        checks: [{ id: 'configuration_active', status: 'warning', reason: 'mounted_bundle_unreadable' }],
      },
      state: {
        sourceMode: 'bundle',
        bundle: { apiVersion: 'greengateway.dev/v1alpha1', sourceDigest: DIGEST, semanticDigest: DIGEST },
        drift: 'changed',
        ledger: null,
        settings: [],
      },
      revisions: [],
    });
    renderView(gateway);
    expect(await screen.findByText(/The mounted bundle has changed since this gateway started/)).toBeTruthy();
    expect(screen.getByText(/The mounted bundle cannot be read/)).toBeTruthy();
  });

  it('asks for the permission before it reads anything', async () => {
    const gateway = fakeGateway({ permissions: ['admin:audit:read'] });
    renderView(gateway);
    expect(await screen.findByText('Your session does not include admin:config:read.')).toBeTruthy();
    expect(gateway.calls.map(({ path }) => path)).toEqual(['/v1/admin/capabilities']);
  });

  it('checks, plans, acknowledges by name and records a bundle, then says to restart', async () => {
    const gateway = fakeGateway();
    renderView(gateway);
    await chooseBundle();
    fireEvent.click(screen.getByRole('button', { name: 'Check and compare' }));

    const heading = await screen.findByRole('heading', { name: 'What would change' });
    await waitFor(() => expect(document.activeElement).toBe(heading));
    expect(screen.getByText('changed: false to true')).toBeTruthy();
    expect(screen.getByText('changed: secret reference')).toBeTruthy();
    expect(screen.getByText('changed: 1 added, 0 removed, 2 changed')).toBeTruthy();
    expect(currentStep()).toBe('Review the changes');

    const record = screen.getByRole('button', { name: 'Record revision' }) as HTMLButtonElement;
    expect(record.disabled).toBe(true);
    fireEvent.click(screen.getByRole('checkbox', { name: RISK }));
    expect(record.disabled).toBe(false);
    expect(currentStep()).toBe('Record the revision');
    fireEvent.click(record);

    expect(await screen.findByRole('heading', { name: 'Revision 3 is recorded' })).toBeTruthy();
    expect(screen.getByText(/Restart it the way you deployed it/)).toBeTruthy();
    expect(currentStep()).toBe('Restart the gateway');

    const [acknowledged] = gateway.sent('/config/plans/plan-1/acknowledgements');
    expect(acknowledged.body).toEqual({ riskCodes: [RISK] });
    const [stored] = gateway.sent('/config/revisions');
    expect(stored.body).toEqual({ planId: 'plan-1', stageOnly: true, files: { 'bundle.yaml': '\uFEFFapiVersion: x\n' } });
    expect(stored.headers.get('if-match')).toBe('"rev-2"');
    expect(stored.headers.get('idempotency-key')).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('applies a change of one document at once when the plan allows it', async () => {
    const gateway = fakeGateway({ plan: plan({ riskCodes: [], activation: 'live' }), live: true });
    renderView(gateway);
    await chooseBundle();
    fireEvent.click(screen.getByRole('button', { name: 'Check and compare' }));
    expect(await screen.findByRole('button', { name: 'Record revision' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Apply now' }));
    await screen.findByRole('heading', { name: 'Revision 3 is recorded' });
    expect(screen.getByText('It is active now.')).toBeTruthy();
    expect(gateway.sent('/config/revisions')[0].body).toMatchObject({ stageOnly: false });
  });

  it('repeats an unanswered record under the same key', async () => {
    const gateway = fakeGateway({ plan: plan({ riskCodes: [] }), recordAnswers: [503] });
    renderView(gateway);
    await chooseBundle();
    fireEvent.click(screen.getByRole('button', { name: 'Check and compare' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Record revision' }));
    const alert = await screen.findByText(/configuration store is unavailable \(ledger\.unavailable\)/);
    expect(alert).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Record revision' }));
    await screen.findByRole('heading', { name: 'Revision 3 is recorded' });
    const keys = gateway.sent('/config/revisions').map(({ headers }) => headers.get('idempotency-key'));
    expect(keys).toHaveLength(2);
    expect(keys[0]).toBe(keys[1]);
    expect(gateway.sent('/config/plans/plan-1/acknowledgements')).toHaveLength(0);
  });

  it('asks again for an acceptance that ended before the revision was recorded', async () => {
    const gateway = fakeGateway({ recordAnswers: [503, 409] });
    renderView(gateway);
    await chooseBundle();
    fireEvent.click(screen.getByRole('button', { name: 'Check and compare' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: RISK }));
    const record = () => screen.getByRole('button', { name: 'Record revision' }) as HTMLButtonElement;
    fireEvent.click(record());
    await screen.findByText(/ledger\.unavailable/);
    fireEvent.click(record());
    await screen.findByText(/apply\.acknowledgement_required/);
    await waitFor(() => expect(record().disabled).toBe(true));
    expect(gateway.sent('/config/plans/plan-1/acknowledgements')).toHaveLength(1);

    fireEvent.click(screen.getByRole('checkbox', { name: RISK }));
    fireEvent.click(record());
    await screen.findByRole('heading', { name: 'Revision 3 is recorded' });
    expect(gateway.sent('/config/plans/plan-1/acknowledgements')).toHaveLength(2);
  });

  it('drops a plan whose base has moved', async () => {
    const gateway = fakeGateway({ plan: plan({ riskCodes: [] }), recordAnswers: [412] });
    renderView(gateway);
    await chooseBundle();
    fireEvent.click(screen.getByRole('button', { name: 'Check and compare' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Record revision' }));
    expect(await screen.findByText(/Someone recorded another revision first/)).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'What would change' })).toBeNull();
    // The chosen files stay, so the bundle can be compared again.
    expect(screen.getByRole('button', { name: 'Check and compare' })).toHaveProperty('disabled', false);
  });

  it('lists what is wrong with a bundle, as text, and plans nothing', async () => {
    const gateway = fakeGateway({
      validation: {
        valid: false,
        bundle: null,
        diagnostics: [
          {
            severity: 'error',
            code: 'bundle.unknown_field',
            message: '<img src=x onerror=alert(1)>',
            file: 'deployment.yaml',
            pointer: '/settings/x',
            line: 4,
            column: 2,
          },
        ],
      },
    });
    renderView(gateway);
    await chooseBundle();
    fireEvent.click(screen.getByRole('button', { name: 'Check and compare' }));
    expect(await screen.findByText(/<img src=x/)).toBeTruthy();
    expect(screen.getByText('deployment.yaml:4:2 /settings/x (bundle.unknown_field)')).toBeTruthy();
    expect(document.querySelector('img')).toBeNull();
    expect(gateway.sent('/config/plans')).toHaveLength(0);
  });

  it('offers no way to accept a risk the gateway refuses online', async () => {
    const gateway = fakeGateway({ plan: plan({ acknowledgeableOnline: false }) });
    renderView(gateway);
    await chooseBundle();
    fireEvent.click(screen.getByRole('button', { name: 'Check and compare' }));
    expect(await screen.findByText(/could lock every administrator out/)).toBeTruthy();
    expect(screen.queryByRole('checkbox', { name: RISK })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Record revision' })).toBeNull();
  });

  it('rolls back to an earlier revision without sending files', async () => {
    const gateway = fakeGateway({
      plan: plan({ operation: 'rollback', rollbackOf: 'rev-1', riskCodes: [] }),
    });
    renderView(gateway);
    fireEvent.click(await screen.findByRole('button', { name: 'Roll back to revision 1' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Record rollback' }));
    await screen.findByRole('heading', { name: 'Revision 3 is recorded' });
    expect(gateway.sent('/config/plans')[0].body).toEqual({ rollbackTo: 'rev-1' });
    expect(gateway.sent('/config/rollback/rev-1')[0].body).toEqual({ planId: 'plan-1', stageOnly: true });
    expect(screen.queryByRole('button', { name: 'Roll back to revision 2' })).toBeNull();
  });

  it('downloads an export and lists what to replace', async () => {
    renderView(fakeGateway());
    fireEvent.click(await screen.findByRole('button', { name: 'Export' }));
    const link = (await screen.findByRole('link', { name: 'bundle.yaml' })) as HTMLAnchorElement;
    expect(link.download).toBe('bundle.yaml');
    expect(within(screen.getByRole('list', { name: 'Placeholders' })).getByText(/give a secret reference/)).toBeTruthy();
    expect(screen.getByText('LISTEN_ADDR')).toBeTruthy();
  });

  it('refuses an answer it does not read', async () => {
    renderView(fakeGateway({ status: { ...setupStatus('ledger'), extra: 1 } as unknown as SetupStatus }));
    expect(await screen.findByText('The gateway returned an answer this console does not read.')).toBeTruthy();
  });
});

describe('readBundleFiles', () => {
  it('refuses what cannot be a bundle', async () => {
    await expect(readBundleFiles([])).rejects.toThrow('Choose the bundle’s files.');
    await expect(readBundleFiles([new File([new Uint8Array([0xff])], 'a.yaml')])).rejects.toThrow('UTF-8');
    await expect(readBundleFiles([new File(['1'], 'a.yaml'), new File(['2'], 'a.yaml')])).rejects.toThrow(
      'same name',
    );
    await expect(
      readBundleFiles(Array.from({ length: 257 }, (_, index) => new File([''], `${index}.yaml`))),
    ).rejects.toThrow('at most 256');
  });
});

async function chooseBundle() {
  const input = await screen.findByLabelText(/Bundle files/);
  fireEvent.change(input, { target: { files: [new File(['\uFEFFapiVersion: x\n'], 'bundle.yaml')] } });
  await waitFor(() =>
    expect(screen.getByRole('button', { name: 'Check and compare' })).toHaveProperty('disabled', false),
  );
}

function currentStep(): string | null | undefined {
  return document.querySelector('[aria-current="step"]')?.textContent;
}

function renderView(gateway: ReturnType<typeof fakeGateway>) {
  vi.stubGlobal('fetch', gateway.fetch);
  clearMemoryToken();
  setMemoryToken('generated-opaque-test-token');
  render(<SetupCenterView />);
}

const EVERY_ACTION: SetupActions = { validate: true, export: true, plan: true, stage: true, rollback: true };

function setupStatus(sourceMode: SetupStatus['sourceMode'], actions: Partial<SetupActions> = EVERY_ACTION): SetupStatus {
  return {
    sourceMode,
    checks: [
      { id: 'authentication', status: 'pass', reason: 'passed' },
      { id: 'csrf', status: 'warning', reason: 'csrf_disabled' },
      { id: 'configuration_active', status: 'skipped', reason: 'environment_mode' },
      { id: 'new_check', status: 'warning', reason: 'new_reason' },
    ],
    actions: { validate: false, export: false, plan: false, stage: false, rollback: false, ...actions },
  };
}

function revision(sequence: number): RevisionRecord {
  return {
    revision: `rev-${sequence}`,
    sequence,
    recordHash: DIGEST,
    operation: sequence === 1 ? 'seed' : 'apply',
    actorKind: 'principal',
    activation: 'restart',
    recordedAtMs: 1_780_000_000_000,
    appliedOnline: sequence !== 1,
    changedSections: ['security'],
    riskCodes: [],
    bundle: { apiVersion: 'greengateway.dev/v1alpha1', name: 'example', profile: 'migration', sourceDigest: DIGEST },
  };
}

const DIFF: ConfigDiff = {
  changed: true,
  severity: 'high',
  riskCodes: [RISK],
  sections: ['policy', 'security'],
  changes: [
    change('CSRF_ENABLED', { value: { display: 'shown', before: false, after: true } }),
    change('SESSION_KEY', { value: { display: 'reference' } }),
    change('policy.rules', {
      riskCodes: [RISK],
      value: { display: 'withheld' },
      entries: { added: 1, removed: 0, changed: 2 },
    }),
  ],
};

function change(field: string, rest: Partial<ConfigDiff['changes'][number]>): ConfigDiff['changes'][number] {
  return {
    field,
    section: 'security',
    kind: 'changed',
    class: 'restart',
    effect: 'tightens',
    severity: 'none',
    riskCodes: [],
    value: { display: 'withheld' },
    ...rest,
  };
}

function plan(overrides: Partial<ConfigPlan> = {}): ConfigPlan {
  return {
    id: 'plan-1',
    operation: 'apply',
    base: 'rev-2',
    baseEtag: '"rev-2"',
    sourceDigest: DIGEST,
    semanticDigest: DIGEST,
    diff: DIFF,
    riskCodes: [RISK],
    acknowledgeableOnline: true,
    changedSections: ['policy', 'security'],
    requiredPermissions: ['admin:config:write'],
    activation: 'restart',
    createdAtMs: 1_780_000_000_000,
    expiresAtMs: 1_780_000_900_000,
    acknowledgement: null,
    ...overrides,
  };
}

type Sent = { path: string; method: string; body: unknown; headers: Headers };

function fakeGateway({
  permissions = ['admin:config:read'],
  status = setupStatus('ledger'),
  state = {
    sourceMode: 'ledger',
    bundle: { apiVersion: 'greengateway.dev/v1alpha1', sourceDigest: DIGEST, semanticDigest: DIGEST },
    drift: null,
    ledger: { revisions: 2, desired: revision(2), active: 'rev-2', restartPending: false },
    settings: [],
  },
  revisions = [revision(2), revision(1)],
  plan: planned = plan(),
  validation = {
    valid: true,
    bundle: { apiVersion: 'greengateway.dev/v1alpha1', sourceDigest: DIGEST, semanticDigest: DIGEST },
    diagnostics: [],
  },
  recordAnswers = [],
  live = false,
}: {
  permissions?: string[];
  status?: SetupStatus;
  state?: ConfigState;
  revisions?: RevisionRecord[];
  plan?: ConfigPlan;
  validation?: unknown;
  recordAnswers?: number[];
  live?: boolean;
} = {}) {
  const calls: Sent[] = [];
  const refusals = [...recordAnswers];
  const fetch = vi.fn((input: RequestInfo | URL, init: RequestInit = {}) => {
    const { pathname } = new URL(String(input), 'http://localhost');
    const method = init.method ?? 'GET';
    const body = typeof init.body === 'string' ? (JSON.parse(init.body) as unknown) : null;
    calls.push({ path: pathname, method, body, headers: new Headers(init.headers) });
    const recorded = () => {
      const refused = refusals.shift();
      if (refused !== undefined) {
        return json(refused, { error: 'refused', reason: REFUSALS[refused] });
      }
      return json(201, { revision: revision(3), replayed: false, desired: true, active: live, restartPending: !live });
    };
    switch (`${method} ${pathname}`) {
      case 'GET /v1/admin/capabilities':
        return json(200, { permissions });
      case 'GET /v1/admin/setup/status':
        return json(200, status);
      case 'GET /v1/admin/config':
        return json(200, state);
      case 'GET /v1/admin/config/revisions':
        return json(200, { revisions, nextBefore: null });
      case 'POST /v1/admin/config/validate':
        return json(200, validation);
      case 'POST /v1/admin/config/plans':
        return json(201, planned);
      case 'POST /v1/admin/config/plans/plan-1/acknowledgements':
        return json(200, {
          ...planned,
          acknowledgement: { riskCodes: planned.riskCodes, expiresAtMs: planned.expiresAtMs },
        });
      case 'POST /v1/admin/config/revisions':
      case 'POST /v1/admin/config/rollback/rev-1':
        return recorded();
      case 'POST /v1/admin/config/exports':
        return json(200, {
          sourceMode: 'ledger',
          revision: 'rev-2',
          files: { 'bundle.yaml': 'kind: GatewayBundle\n' },
          unresolved: [{ pointer: '/upstream/url', reason: 'legacy_inline_secret' }],
          bootstrapInputs: ['LISTEN_ADDR'],
          omittedSettings: [],
        });
      default:
        return Promise.reject(new Error(`unexpected request: ${method} ${pathname}`));
    }
  });
  return {
    fetch,
    calls,
    sent: (route: string) => calls.filter(({ path, method }) => method === 'POST' && path === `/v1/admin${route}`),
  };
}

// What the gateway names when it answers a record with each status.
const REFUSALS: Record<number, string> = {
  409: 'apply.acknowledgement_required',
  412: 'ledger.stale',
  503: 'ledger.unavailable',
};

function json(status: number, body: unknown): Promise<Response> {
  return Promise.resolve(
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }),
  );
}
