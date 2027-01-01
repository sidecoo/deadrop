import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const repoRoot = resolve(__dirname, '../..');

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'deadrop-browser-node-shims',
      enforce: 'pre',
      configureServer(server) {
        server.middlewares.use((req, _res, next) => {
          if (req.url === '/tunnel-frame') {
            req.url = '/tunnel-frame.html';
          }
          next();
        });
      },
      resolveId(id) {
        if (id === 'node:fs/promises' || id === 'node:path' || id === 'fs/promises' || id === 'fs' || id === 'path') {
          return resolve(__dirname, 'src/lib/node-shim.ts');
        }
        return null;
      },
    },
  ],
  resolve: {
    conditions: ['browser', 'import', 'module', 'default'],
    dedupe: [
      'react',
      'react-dom',
      'viem',
      '@nymproject/mix-fetch',
      '@nymproject/mix-tunnel',
      '@nymproject/mix-websocket',
    ],
    alias: [
      { find: /^buffer$/, replacement: 'buffer/' },
      { find: /^@deadrop\/nym-transport$/, replacement: resolve(repoRoot, 'packages/nym-transport/src/index.browser.ts') },
      { find: /^@deadrop\/nym-transport\/(.+)$/, replacement: `${resolve(repoRoot, 'packages/nym-transport/src')}/$1` },
      { find: /^@deadrop\/exit-hotswap$/, replacement: resolve(repoRoot, 'packages/exit-hotswap/src/index.ts') },
    ],
  },
  server: {
    fs: {
      allow: [repoRoot],
    },
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    cssCodeSplit: false,
    rollupOptions: {
      input: {
        main: resolve(__dirname, 'index.html'),
        tunnelFrame: resolve(__dirname, 'tunnel-frame.html'),
      },
      output: {
        manualChunks(id) {
          if (
            id.includes('preload-helper') ||
            id.includes('commonjsHelpers') ||
            id.includes('node_modules/buffer') ||
            id.includes('node_modules/base64-js') ||
            id.includes('node_modules/ieee754') ||
            id.includes('src/lib/buffer-polyfill.ts')
          ) {
            return 'vendor-polyfills';
          }
          if (id.includes('node_modules/react') || id.includes('node_modules/react-dom')) {
            return 'vendor-react';
          }
          if (id.includes('node_modules/viem')) {
            return 'vendor-crypto';
          }
          if (id.includes('@nymproject')) {
            return 'vendor-nym';
          }
          return undefined;
        },
      },
    },
  },
});
