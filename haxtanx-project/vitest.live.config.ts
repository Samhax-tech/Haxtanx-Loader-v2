import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: false,
    environment: 'node',
    testTimeout: 30_000,
    hookTimeout: 30_000,
    include: ['apps/backend/api/src/__tests__/stage0.live-infra.test.ts'],
    exclude: ['**/node_modules/**', '**/dist/**']
  }
});
