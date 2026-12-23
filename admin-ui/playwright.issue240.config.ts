import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig, devices } from '@playwright/test';

const adminUiRoot = path.dirname(fileURLToPath(import.meta.url));
const liveServer = path.join(
  adminUiRoot,
  'tests',
  'fixtures',
  'issue-240-live-server.mjs',
);
const fixtureCommand = `"${process.execPath}" "${liveServer}"`;
// A real standalone gateway serving its own embedded admin UI, for the
// Policy Studio workbench (#243 item 18).
const policyStudioServer = path.join(
  adminUiRoot,
  'tests',
  'fixtures',
  'policy-studio-live-server.mjs',
);
// Two real cluster-mode gateways sharing one PostgreSQL database in a
// throwaway Docker container, for the cluster Studio spec (#243 item 22).
const policyStudioClusterServer = path.join(
  adminUiRoot,
  'tests',
  'fixtures',
  'policy-studio-cluster-live-server.mjs',
);
// A real ledger-mode gateway for the Setup Center (#242).
const setupCenterServer = path.join(
  adminUiRoot,
  'tests',
  'fixtures',
  'setup-center-live-server.mjs',
);
// Real HTTPS gateways with admin sessions behind a disposable OIDC provider.
const adminSessionServer = path.join(
  adminUiRoot,
  'tests',
  'fixtures',
  'admin-session-live-server.mjs',
);
const viteEnvironment = stringEnvironment({
  ...process.env,
  GREENGATEWAY_BACKEND_URL: 'http://127.0.0.1:43202',
});

export default defineConfig({
  testDir: 'tests',
  testMatch: [
    'issue-240-live.spec.ts',
    'admin-session-live.spec.ts',
    'policy-studio-live.spec.ts',
    'policy-studio-cluster-live.spec.ts',
    'setup-center-live.spec.ts',
  ],
  fullyParallel: false,
  workers: 1,
  timeout: 90_000,
  expect: {
    timeout: 10_000,
  },
  use: {
    baseURL: 'http://127.0.0.1:43203',
    trace: 'off',
    viewport: { width: 1440, height: 1000 },
  },
  webServer: [
    {
      name: 'issue-240-real-gateway',
      command: fixtureCommand,
      cwd: adminUiRoot,
      url: 'http://127.0.0.1:43202/readyz',
      reuseExistingServer: false,
      timeout: 300_000,
      stdout: 'pipe',
      stderr: 'pipe',
    },
    {
      name: 'admin-session-real-gateway',
      command: `"${process.execPath}" "${adminSessionServer}"`,
      cwd: adminUiRoot,
      // Ready once every gateway answers over TLS verified against the run's CA.
      url: 'http://127.0.0.1:43211/__fixture/ready',
      // SIGTERM lets the fixture stop its gateways and delete the run's keys
      // and state; Playwright would otherwise SIGKILL it. Ignored on Windows.
      gracefulShutdown: { signal: 'SIGTERM', timeout: 10_000 },
      reuseExistingServer: false,
      timeout: 300_000,
      stdout: 'pipe',
      stderr: 'pipe',
    },
    {
      name: 'policy-studio-real-gateway',
      command: `"${process.execPath}" "${policyStudioServer}"`,
      cwd: adminUiRoot,
      url: 'http://127.0.0.1:43222/readyz',
      // SIGTERM lets the fixture stop its gateway and delete the run's
      // state; Playwright would otherwise SIGKILL it. Ignored on Windows.
      gracefulShutdown: { signal: 'SIGTERM', timeout: 10_000 },
      reuseExistingServer: false,
      timeout: 300_000,
      stdout: 'pipe',
      stderr: 'pipe',
    },
    {
      name: 'policy-studio-cluster-gateways',
      command: `"${process.execPath}" "${policyStudioClusterServer}"`,
      cwd: adminUiRoot,
      // Ready once both replicas answer /readyz.
      url: 'http://127.0.0.1:43231/__fixture/ready',
      // SIGTERM lets the fixture stop its replicas, remove the database
      // container and delete the run's state; Playwright would otherwise
      // SIGKILL it. Ignored on Windows.
      gracefulShutdown: { signal: 'SIGTERM', timeout: 10_000 },
      reuseExistingServer: false,
      timeout: 300_000,
      stdout: 'pipe',
      stderr: 'pipe',
    },
    {
      name: 'setup-center-real-gateway',
      command: `"${process.execPath}" "${setupCenterServer}"`,
      cwd: adminUiRoot,
      url: 'http://127.0.0.1:43241/__fixture/ready',
      // As above: SIGTERM lets the fixture stop its gateway and clean up.
      gracefulShutdown: { signal: 'SIGTERM', timeout: 10_000 },
      reuseExistingServer: false,
      timeout: 300_000,
      stdout: 'pipe',
      stderr: 'pipe',
    },
    {
      name: 'issue-240-admin-ui',
      command:
        'npm run dev -- --host 127.0.0.1 --port 43203 --strictPort',
      cwd: adminUiRoot,
      env: viteEnvironment,
      url: 'http://127.0.0.1:43203/admin/',
      reuseExistingServer: false,
      timeout: 120_000,
      stdout: 'pipe',
      stderr: 'pipe',
    },
  ],
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});

function stringEnvironment(
  source: NodeJS.ProcessEnv,
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(source).filter(
      (entry): entry is [string, string] => entry[1] !== undefined,
    ),
  );
}
