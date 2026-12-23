/// <reference types="vitest/config" />
import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  test: {setupFiles: ['./test/locale.ts']},
  json: {namedExports: false, stringify: true},
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.endsWith('/src/locales/en.json')) return 'en';
          if (id.includes('/node_modules/')) return 'vendor';
        },
      },
    },
  },
  server: {
    fs: {deny: ['.env','.env.*','*.{crt,pem,key}','**/.git/**','**/.local/**','**/.venv/**','**/.marshal/**']},
    proxy: {'/api': {target: 'http://127.0.0.1:8000', changeOrigin: false}},
  },
});
