import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov', 'html'],
      include: ['src/**/*.ts'],
      exclude: ['src/**/*.d.ts', 'src/**/server.ts'],
    },
    testTimeout: 10000,
  },
  resolve: {
    alias: {
      '@shared': '/src/shared',
      '@idp': '/src/idp',
      '@gateway': '/src/gateway',
      '@authz': '/src/authz',
      '@session': '/src/session',
    },
  },
});
