#!/usr/bin/env node
// Retakes the README's screenshots (docs/images/readme) from the running quick
// start. Install the admin UI's packages first, then:
//
//   docker compose -f docker-compose.quickstart.yml down --volumes
//   docker compose -f docker-compose.quickstart.yml run --rm demo | tee demo.txt
//   ADMIN_TOKEN=$(grep '^eyJ' demo.txt) node scripts/capture-readme-screenshots.mjs
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const base = process.env.GATEWAY_URL ?? 'http://localhost:8080';
const token = process.env.ADMIN_TOKEN;
if (!token) {
  console.error('Set ADMIN_TOKEN to the token the quick start printed.');
  process.exit(1);
}
const file = (name) => fileURLToPath(new URL(`../docs/images/readme/${name}.png`, import.meta.url));
const { chromium } = createRequire(new URL('../admin-ui/package.json', import.meta.url))('playwright');

const orders = ['1042', '1043', '1044', '1045', '1046'];
for (const [method, count] of [['GET', 14], ['POST', 6], ['PATCH', 3]]) {
  for (let i = 0; i < count; i += 1) {
    await fetch(`${base}/orders/${orders[i % orders.length]}`, {
      method,
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: method === 'GET' ? undefined : '{"note":"sample"}',
    });
  }
}

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
for (const theme of ['light', 'dark']) {
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    deviceScaleFactor: 2,
    colorScheme: theme,
    reducedMotion: 'reduce',
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  await page.goto(`${base}/admin`);
  await page.locator('textarea, input[type=password]').first().fill(token);
  await page.getByLabel(/keep me signed in/i).check();
  await page.getByRole('button', { name: /^save/i }).click();
  await page.getByRole('columnheader', { name: 'Routes decide' }).waitFor();
  await page.waitForTimeout(1_000);
  await page.screenshot({ path: file(`dashboard-${theme}`) });

  await page.goto(`${base}/admin/policy/rules/editor`);
  await page.getByLabel('DELETE').check();
  await page.getByLabel('Path pattern').fill('/orders/{id}');
  await page.getByText(/This rule would have matched/).waitFor();
  await page.getByRole('heading', { name: 'New rule', level: 2 }).click();
  await page.screenshot({ path: file(`rule-editor-${theme}`) });

  await page.goto(`${base}/admin/logs`);
  await page.getByLabel('Event type').fill('tool.invoke_rejected');
  await page.getByRole('button', { name: 'Apply filters' }).click();
  await page.getByRole('cell', { name: 'tool.invoke_rejected' }).first().waitFor();
  await page.waitForTimeout(1_000);
  await page.locator('tbody button').first().click();
  await page.locator('tbody pre').first().waitFor();
  await page.screenshot({ path: file(`logs-${theme}`) });
  await context.close();
}
await browser.close();
