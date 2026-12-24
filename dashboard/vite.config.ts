import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath, URL } from 'node:url';

// The API is always reached via relative paths (/v1, /health). In dev, Vite
// proxies them to the FastAPI server; in compose, nginx does the same.
const API_TARGET = process.env.AGENTSHIELD_API ?? 'http://127.0.0.1:8000';

export default defineConfig({
  // GitHub Pages serves under /<repo>/; set VITE_BASE=/<repo>/ for that build.
  base: process.env.VITE_BASE ?? '/',
  plugins: [react()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/v1': { target: API_TARGET, changeOrigin: false },
      '/health': { target: API_TARGET, changeOrigin: false },
      '/ready': { target: API_TARGET, changeOrigin: false },
    },
  },
  preview: { host: '127.0.0.1', port: 4173 },
  build: {
    sourcemap: false,
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks(id: string) {
          if (!id.includes('node_modules')) return undefined;
          if (id.includes('@codemirror') || id.includes('@uiw') || id.includes('@lezer')) return 'codemirror';
          if (id.includes('@xyflow') || id.includes('d3-')) return 'graph';
          if (id.includes('recharts') || id.includes('victory')) return 'charts';
          return 'vendor';
        },
      },
    },
  },
});
