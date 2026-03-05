import { defineConfig } from '@playwright/test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export default defineConfig({
  testDir: './tests',
  testMatch: '**/*.spec.ts',
  timeout: 30_000,
  retries: 0,
  use: {
    headless: true,
    baseURL: 'http://127.0.0.1:3100'
  },
  webServer: {
    command: 'PORT=3100 bun run start',
    cwd: __dirname,
    port: 3100,
    timeout: 120_000,
    reuseExistingServer: false
  }
});
