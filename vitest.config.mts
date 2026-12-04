import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
    // Core engines must be deterministic: no network, no real clocks leaking between tests.
    restoreMocks: true,
    unstubEnvs: true,
    unstubGlobals: true,
  },
});
