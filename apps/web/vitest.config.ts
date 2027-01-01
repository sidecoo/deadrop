import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const repoRoot = resolve(__dirname, '../..');

export default defineConfig({
  plugins: [react()],
  resolve: {
    conditions: ['browser', 'import', 'module', 'default'],
    alias: [
      { find: /^@deadrop\/nym-transport$/, replacement: resolve(repoRoot, 'packages/nym-transport/src/index.browser.ts') },
      { find: /^@deadrop\/nym-transport\/(.+)$/, replacement: `${resolve(repoRoot, 'packages/nym-transport/src')}/$1` },
      { find: /^@deadrop\/exit-hotswap$/, replacement: resolve(repoRoot, 'packages/exit-hotswap/src/index.ts') },
    ],
  },
  test: {
    environment: 'jsdom',
    globals: false,
    include: ['test/**/*.test.ts', 'test/**/*.test.tsx'],
  },
});
