import { defineConfig } from '@playwright/test'
// Runs against the Compose stack, with nothing mocked. The header gives this run its own
// allowance in the rate limit.
export default defineConfig({
  testDir: 'stack',
  timeout: 60000,
  forbidOnly: !!process.env.CI,
  use: {
    baseURL: process.env.STACK_URL ?? 'http://127.0.0.1:8080',
    viewport: { width: 1280, height: 900 },
    extraHTTPHeaders: { 'X-Forwarded-For': '198.51.100.9' },
  },
})
