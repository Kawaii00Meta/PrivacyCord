import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';

const __dirname = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      'libsodium-wrappers': resolve(__dirname, 'node_modules/libsodium-wrappers/dist/modules/libsodium-wrappers.js'),
    },
  },
  optimizeDeps: {
    include: ['libsodium-wrappers'],
  },
  build: {
    commonjsOptions: {
      transformMixedEsModules: true,
      include: [/libsodium-wrappers/, /node_modules/],
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/register': { target: 'http://localhost:8787' },
      '/login': { target: 'http://localhost:8787' },
      '/challenge': { target: 'http://localhost:8787' },
      '/user': { target: 'http://localhost:8787' },
      '/channel': { target: 'http://localhost:8787' },
      '/ws': { target: 'ws://localhost:8787', ws: true },
    },
  },
});
