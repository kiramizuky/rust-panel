const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: './tests',
  timeout: 30000,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: process.env.PANELKU_URL || 'http://127.0.0.1:54321',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
});
