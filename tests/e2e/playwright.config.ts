import { defineConfig, devices } from '@playwright/test';

const baseURL = process.env.INFRATWIN_BASE_URL || 'http://127.0.0.1:18080';
const htmlReportDir = process.env.PW_HTML_REPORT || 'playwright-report';
const junitOutputFile = process.env.PW_JUNIT_REPORT || 'test-results/junit.xml';
const outputDir = process.env.PW_RESULTS_DIR || 'test-results';

export default defineConfig({
  testDir: './specs',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  outputDir,
  reporter: [
    ['list'],
    ['html', { outputFolder: htmlReportDir, open: 'never' }],
    ['junit', { outputFile: junitOutputFile }],
  ],
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
    viewport: { width: 1366, height: 820 },
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});
