import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
  },
  resolve: {
    alias: {
      '@baerae/zkap-zkp-node': fileURLToPath(new URL('./test/stubs/zkap-node.ts', import.meta.url)),
    },
  },
});
