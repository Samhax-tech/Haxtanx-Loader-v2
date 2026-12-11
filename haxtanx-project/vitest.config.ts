import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: false,
    environment: 'node',
    include: [
      'packages/*/src/**/*.test.ts',
      'apps/backend/*/src/**/*.test.ts',
      'apps/billing/src/**/*.test.ts',
      'apps/bot-panel/src/**/*.test.ts'
    ],
    exclude: ['**/node_modules/**', '**/dist/**', '**/*.live-infra.test.ts']
  }
});
