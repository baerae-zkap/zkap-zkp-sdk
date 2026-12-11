import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    node: 'src/node.ts',
    'node-sync': 'src/node-sync.ts',
  },
  format: ['cjs', 'esm'],
  dts: true,
  clean: false,
  outDir: 'dist',
  outExtension: ({ format }) => ({ js: format === 'cjs' ? '.cjs' : '.mjs' }),
});
