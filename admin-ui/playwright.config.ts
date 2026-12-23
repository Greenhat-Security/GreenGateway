import path from 'node:path';

import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  testMatch: ['e2e/**/*.screenshots.ts', 'tests/**/*.screenshot.spec.ts'],
  timeout: 30_000,
  expect: {
    timeout: 5_000,
  },
  // One baseline per name, on every machine: the baseline specs fix the fonts.
  snapshotPathTemplate: '{testDir}/tests/__screenshots__/{arg}{ext}',
  // A missing baseline fails instead of being written and passing next time.
  updateSnapshots: 'none',
  use: {
    baseURL: 'http://127.0.0.1:43173',
    trace: 'retain-on-failure',
    viewport: { width: 1440, height: 1000 },
    launchOptions: {
      env: { ...process.env, FONTCONFIG_FILE: path.join(import.meta.dirname, 'tests/fixtures/fonts.conf') },
    },
  },
  webServer: {
    command: 'npm run dev -- --host 127.0.0.1 --port 43173 --strictPort',
    url: 'http://127.0.0.1:43173/admin/',
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});
