import {defineConfig} from '@playwright/test';

const baseURL = 'http://127.0.0.1:5173';

export default defineConfig({
  testDir: '../../tests/e2e', workers: 1,
  use: {
    baseURL, headless: true, trace: 'retain-on-failure',
    // Existing acceptance tests use Russian labels. The localization spec starts fresh.
    storageState: {cookies: [], origins: [
      {origin: baseURL, localStorage: [{name: 'devard.language', value: 'ru'}]},
    ]},
  },
  outputDir: '../../.local/e2e-results', reporter: 'list',
});
