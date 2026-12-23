import AxeBuilder from '@axe-core/playwright';
import { expect, test, type APIRequestContext, type Browser, type Locator, type Page } from '@playwright/test';
import { spawn } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

// The Setup Center against a real gateway in ledger mode
// (tests/fixtures/setup-center-live-server.mjs), driving the admin UI the
// gateway embeds. The gateway was built from this tree, so a local run needs
// `npm run build` after a UI change.
//
// The tests share one gateway and its ledger and run in order: each records
// the revisions the next one starts from.
const GATEWAY = 'http://127.0.0.1:43242';
const FIXTURE = 'http://127.0.0.1:43241/__fixture';

type Bundle = 'live' | 'restart' | 'lockout' | 'unpinned';
type Run = {
  bundles: Record<Bundle, string>;
  tokens: { operator: string; reader: string };
  ggctl: string;
  scratch: string;
};

let run: Run;

test.describe.serial('Setup Center against a real ledger-mode gateway (#242)', () => {
  test.beforeAll(async ({ request }) => {
    run = (await (await request.get(`${FIXTURE}/run`)).json()) as Run;
  });

  test('refuses a bundle whose file changed after it was pinned', async ({ browser }) => {
    await setupCenter(browser, run.tokens.operator, async (page) => {
      await expect(page.getByText('Configuration ledger')).toBeVisible();
      await expect(row(page, 1)).toContainText('Active');
      await compare(page, 'unpinned');
      await expect(page.getByText('The bundle is not valid.', { exact: false })).toBeVisible();
      await expect(page.getByRole('list', { name: 'Bundle problems' })).toContainText('bundle.digest_mismatch');
      await expect(page.getByRole('heading', { name: 'What would change' })).toHaveCount(0);
    });
  });

  test('applies a policy change while the gateway runs', async ({ browser, request }) => {
    expect(await ordersStatus(request)).toBe(403);
    await setupCenter(browser, run.tokens.operator, async (page) => {
      await compare(page, 'live');
      const apply = page.getByRole('button', { name: 'Apply now' });
      await expect(page.getByRole('heading', { name: 'What would change' })).toBeFocused();
      await expect(apply).toBeDisabled();
      await expectAccessible(page);
      await acceptRisks(page);
      await apply.click();
      await expect(page.getByRole('heading', { name: 'Revision 2 is recorded' })).toBeFocused();
      await expect(page.getByText('It is active now.')).toBeVisible();
      await expect(row(page, 2)).toContainText('Active');
    });
    // The rule now lets the call through to an upstream that does not exist.
    expect(await ordersStatus(request)).not.toBe(403);
  });

  test('records a setting, says a restart is needed, and serves it after one', async ({ browser, request }) => {
    await setupCenter(browser, run.tokens.operator, async (page) => {
      await compare(page, 'restart');
      await expect(page.getByText('This change takes effect when you restart the gateway.')).toBeVisible();
      await expect(page.getByRole('button', { name: 'Apply now' })).toHaveCount(0);
      await acceptRisks(page);
      await page.getByRole('button', { name: 'Record revision' }).click();
      await expect(page.getByRole('heading', { name: 'Revision 3 is recorded' })).toBeVisible();
      const steps = page.getByRole('list', { name: 'Steps' }).getByRole('listitem');
      await expect(steps.filter({ hasText: 'Restart the gateway' })).toHaveAttribute('aria-current', 'step');
      await expect(row(page, 2)).toContainText('Active');
      await expect(row(page, 3)).not.toContainText('Active');
      await expectAccessible(page);

      expect((await request.post(`${FIXTURE}/restart`)).ok()).toBe(true);
      await page.getByRole('button', { name: 'Refresh' }).click();
      await expect(row(page, 3)).toContainText('Active');
    });
  });

  test('will not accept a change that removes every administrator', async ({ browser }) => {
    await setupCenter(browser, run.tokens.operator, async (page) => {
      await compare(page, 'lockout');
      await expect(page.getByText('This change could lock every administrator out', { exact: false })).toBeVisible();
      await expect(page.getByRole('button', { name: /^(Apply now|Record revision)$/ })).toHaveCount(0);
    });
  });

  test('refuses a plan another change overtook, then rolls back', async ({ browser }) => {
    await setupCenter(browser, run.tokens.operator, async (first) => {
      await rollBackTo(first, 2);
      await acceptRisks(first);
      await setupCenter(browser, run.tokens.operator, async (second) => {
        await rollBackTo(second, 1);
        await acceptRisks(second);
        await second.getByRole('button', { name: 'Record rollback' }).click();
        await expect(second.getByRole('heading', { name: 'Revision 4 is recorded' })).toBeVisible();
      });
      await first.getByRole('button', { name: 'Record rollback' }).click();
      await expect(first.getByRole('heading', { name: 'That did not work' })).toBeVisible();
      await expect(first.getByRole('heading', { name: 'What the rollback would change' })).toHaveCount(0);
      await expect(row(first, 4)).toContainText('rollback');
      await expect(row(first, 5)).toHaveCount(0);
    });
  });

  test('exports files and offers a reader no change', async ({ browser }) => {
    await setupCenter(browser, run.tokens.operator, async (page) => {
      await page.getByRole('button', { name: 'Export', exact: true }).click();
      const [download] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('link', { name: 'bundle.yaml' }).click(),
      ]);
      expect(download.suggestedFilename()).toBe('bundle.yaml');
    });
    await setupCenter(browser, run.tokens.reader, async (page) => {
      await expect(page.getByText('Your session cannot check bundles (admin:config:validate).')).toBeVisible();
      await expect(page.getByRole('button', { name: /^(Roll back|Check|Export)/ })).toHaveCount(0);
      await expectAccessible(page);
    });
  });
});

test('ggctl init --web is accessible on every page and works from the keyboard (#242)', async ({ page, request }) => {
  const { ggctl, scratch } = (await (await request.get(`${FIXTURE}/run`)).json()) as Run;
  const output = path.join(scratch, 'from-the-wizard');
  const codeFile = path.join(scratch, 'setup-code');
  const wizard = spawn(ggctl, ['init', '--web', '--output', output, '--code-file', codeFile]);
  const ended = new Promise<number | null>((resolve) => wizard.once('exit', resolve));
  try {
    let said = '';
    wizard.stderr.on('data', (chunk) => (said += String(chunk)));
    await expect.poll(() => said).toMatch(/http:\/\/127\.0\.0\.1:\d+\//);
    await expect.poll(() => existsSync(codeFile) && readFileSync(codeFile, 'utf8').trim()).toBeTruthy();
    await page.goto(said.match(/http:\/\/127\.0\.0\.1:\d+\//)![0]);

    const enter = async (label: string, value: string) => {
      await expect(page.getByLabel(label, { exact: true })).toBeFocused();
      await page.keyboard.type(value);
      await page.keyboard.press('Enter');
    };
    await expectAccessible(page);
    await enter('Setup code', 'not-the-code');
    await expect(page.getByLabel('Setup code', { exact: true })).toHaveAttribute('aria-invalid', 'true');
    await expectAccessible(page);
    await enter('Setup code', readFileSync(codeFile, 'utf8').trim());

    const name = page.getByLabel('Bundle name', { exact: true });
    await tabTo(page, name);
    await page.keyboard.press('ControlOrMeta+a');
    await page.keyboard.type('Not A Name');
    await page.keyboard.press('Enter');
    await expect(page.getByRole('alert')).toBeFocused();
    await expectAccessible(page);
    await tabTo(page, name);
    await page.keyboard.press('ControlOrMeta+a');
    await page.keyboard.type('from-the-wizard');
    await expectAccessible(page);
    await page.keyboard.press('Enter');

    const create = page.getByRole('button', { name: 'Create the bundle' });
    await expect(create).toBeVisible();
    await expectAccessible(page);
    await tabTo(page, create);
    await page.keyboard.press('Enter');
    await expect(create).toHaveCount(0);
    await expectAccessible(page);
    expect(await ended).toBe(0);
    expect(readdirSync(output)).toContain('bundle.yaml');
    expect(existsSync(codeFile)).toBe(false);
  } finally {
    wizard.kill();
  }
});

/** Moves to `target` with the Tab key alone. */
async function tabTo(page: Page, target: Locator) {
  await expect(target).toBeVisible();
  for (let presses = 0; presses < 40; presses += 1) {
    if (await target.evaluate((element) => element === document.activeElement)) return;
    await page.keyboard.press('Tab');
  }
  await expect(target).toBeFocused();
}

async function setupCenter(browser: Browser, token: string, use: (page: Page) => Promise<void>) {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await page.goto(`${GATEWAY}/admin/`);
    // The page's own first request ends the anonymous session and clears the field.
    await expect(page.getByRole('status').filter({ hasText: 'Session ended. Sign in again.' })).toBeVisible();
    await page.getByLabel('Token', { exact: true }).fill(token);
    await page.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Token active in this tab' })).toBeVisible();
    await page.getByRole('link', { name: 'Setup Center', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Production readiness' })).toBeVisible();
    await use(page);
    // The token stays in the page's memory.
    expect(await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]))).not.toContain(token);
  } finally {
    await context.close();
  }
}

async function compare(page: Page, bundle: Bundle) {
  const directory = run.bundles[bundle];
  const files = readdirSync(directory)
    .filter((name) => !name.startsWith('.'))
    .map((name) => path.join(directory, name));
  await page.getByLabel(/^Bundle files/).setInputFiles(files);
  await page.getByRole('button', { name: 'Check and compare' }).click();
}

async function rollBackTo(page: Page, revision: number) {
  await page.getByRole('button', { name: `Roll back to revision ${revision}` }).click();
  await expect(page.getByRole('heading', { name: 'What the rollback would change' })).toBeVisible();
}

async function acceptRisks(page: Page) {
  const risks = page.getByRole('group', { name: 'Accept each risk' }).getByRole('checkbox');
  for (const risk of await risks.all()) await risk.check();
}

function row(page: Page, sequence: number) {
  return page
    .getByRole('region', { name: 'Configuration revisions' })
    .getByRole('row')
    .filter({ has: page.getByRole('button', { name: `Changes in revision ${sequence}`, exact: true }) });
}

async function ordersStatus(request: APIRequestContext) {
  const answer = await request.get(`${GATEWAY}/orders`, {
    headers: { Authorization: `Bearer ${run.tokens.operator}` },
  });
  return answer.status();
}

async function expectAccessible(page: Page) {
  const { violations } = await new AxeBuilder({ page }).include('main').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
}
