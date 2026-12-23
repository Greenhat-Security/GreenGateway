import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

// The Setup Center (issue #242): WCAG 2.0/2.1 A and AA rules and reflow, on
// desktop, at 200% zoom and in both themes, with synthetic data only.

const DIGEST = `sha256:${'a'.repeat(64)}`;

function revision(sequence: number) {
  return {
    revision: `rev-${sequence}`,
    sequence,
    recordHash: DIGEST,
    operation: sequence === 1 ? 'seed' : 'apply',
    actorKind: 'principal',
    activation: 'restart',
    recordedAtMs: 1_780_000_000_000 + sequence * 3_600_000,
    appliedOnline: sequence !== 1,
    changedSections: sequence === 1 ? [] : ['policy', 'security'],
    riskCodes: [],
    bundle: { apiVersion: 'greengateway.dev/v1alpha1', name: 'example', profile: 'migration', sourceDigest: DIGEST },
  };
}

function change(field: string, value: object, rest: object = {}) {
  return {
    field,
    section: 'security',
    kind: 'changed',
    class: 'restart',
    effect: 'tightens',
    severity: 'none',
    riskCodes: [],
    value,
    ...rest,
  };
}

const PLAN = {
  id: 'plan-1',
  operation: 'apply',
  base: 'rev-2',
  baseEtag: '"rev-2"',
  sourceDigest: DIGEST,
  semanticDigest: DIGEST,
  diff: {
    changed: true,
    severity: 'high',
    riskCodes: ['risk.policy_broadened'],
    sections: ['policy', 'security'],
    changes: [
      change('CSRF_ENABLED', { display: 'shown', before: false, after: true }),
      change('policy.rules', { display: 'withheld' }, {
        effect: 'loosens',
        riskCodes: ['risk.policy_broadened'],
        entries: { added: 1, removed: 0, changed: 2 },
      }),
    ],
  },
  riskCodes: ['risk.policy_broadened'],
  acknowledgeableOnline: true,
  changedSections: ['policy', 'security'],
  requiredPermissions: ['admin:config:write', 'admin:policy:write'],
  activation: 'restart',
  createdAtMs: 1_780_010_000_000,
  expiresAtMs: 1_780_010_900_000,
  acknowledgement: null,
};

const ANSWERS: Record<string, object> = {
  'GET /capabilities': { permissions: ['admin:config:read'] },
  'GET /setup/status': {
    sourceMode: 'ledger',
    checks: [
      { id: 'authentication', status: 'pass', reason: 'passed' },
      { id: 'identity_provider', status: 'pass', reason: 'passed' },
      { id: 'policy_roles', status: 'warning', reason: 'policy_wildcard_role' },
      { id: 'upstream', status: 'skipped', reason: 'connections_not_checked' },
      { id: 'configuration_active', status: 'warning', reason: 'restart_pending' },
    ],
    actions: { validate: true, export: true, plan: true, stage: true, rollback: true },
  },
  'GET /config': {
    sourceMode: 'ledger',
    bundle: { apiVersion: 'greengateway.dev/v1alpha1', sourceDigest: DIGEST, semanticDigest: DIGEST },
    drift: null,
    ledger: { revisions: 2, desired: revision(2), active: 'rev-1', restartPending: true },
    settings: [],
  },
  'GET /config/revisions': { revisions: [revision(2), revision(1)], nextBefore: null },
  'POST /config/validate': {
    valid: true,
    bundle: { apiVersion: 'greengateway.dev/v1alpha1', sourceDigest: DIGEST, semanticDigest: DIGEST },
    diagnostics: [],
  },
  'POST /config/plans': PLAN,
  'POST /config/exports': {
    sourceMode: 'ledger',
    revision: 'rev-2',
    files: { 'bundle.yaml': 'kind: GatewayBundle\n', 'deployment.yaml': 'kind: GatewayDeployment\n' },
    unresolved: [{ pointer: '/upstream/url', reason: 'legacy_inline_secret' }],
    bootstrapInputs: ['LISTEN_ADDR'],
    omittedSettings: [],
  },
};

async function openPlan(page: Page) {
  await page.route('**/version', (route) =>
    route.fulfill({ json: { version: 'synthetic-fixture', admin_login_configured: false } }),
  );
  await page.route('**/v1/admin/**', (route) => {
    const request = route.request();
    const answer = ANSWERS[`${request.method()} ${new URL(request.url()).pathname.replace('/v1/admin', '')}`];
    return answer ? route.fulfill({ json: answer }) : route.fulfill({ status: 404, json: { error: 'not found' } });
  });
  await page.goto('/admin/setup');
  await page.getByLabel(/^Bundle files/).setInputFiles({
    name: 'bundle.yaml',
    mimeType: 'application/yaml',
    buffer: Buffer.from('kind: GatewayBundle\n'),
  });
  await page.getByRole('button', { name: 'Check and compare' }).click();
  await expect(page.getByRole('heading', { name: 'What would change' })).toBeFocused();
  await page.getByRole('button', { name: 'Export', exact: true }).click();
  await expect(page.getByRole('link', { name: 'deployment.yaml' })).toBeVisible();
  await page.mouse.move(0, 0);
}

for (const theme of ['light', 'dark']) {
  for (const [size, viewport] of Object.entries({
    desktop: { width: 1440, height: 1000 },
    // 200% zoom on a 1280x720 screen.
    zoom: { width: 640, height: 360 },
    mobile: { width: 390, height: 844 },
  })) {
    test(`Setup Center ${theme} ${size}`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await page.addInitScript((value) => localStorage.setItem('greengateway_admin_theme', value), theme);
      await openPlan(page);
      await page.screenshot({ path: `.screenshots/setup-center-${theme}-${size}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
      const { violations } = await new AxeBuilder({ page })
        .include('main')
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      expect(violations.map(({ id, nodes }) => `${id}: ${nodes.map(({ html }) => html).join(' ')}`)).toEqual([]);
    });
  }
}

test('Setup Center records a change with the keyboard', async ({ page }) => {
  await openPlan(page);
  await page.getByRole('heading', { name: 'What would change' }).focus();
  const record = page.getByRole('button', { name: 'Record revision' });
  await expect(record).toBeDisabled();
  const risk = page.getByRole('checkbox', { name: 'risk.policy_broadened' });
  for (let press = 0; press < 5 && !(await risk.evaluate((node) => node === document.activeElement)); press += 1) {
    await page.keyboard.press('Tab');
  }
  await expect(risk).toBeFocused();
  await page.keyboard.press('Space');
  await page.keyboard.press('Tab');
  await expect(record).toBeFocused();
  await expect(record).toBeEnabled();
});
