import { readFileSync } from 'node:fs';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')) as {
  version: string;
};
const apiProxyTarget = process.env.VITE_API_PROXY_TARGET || 'http://localhost:8000';

export default defineConfig({
  plugins: [react()],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  server: {
    proxy: {
      '/api': apiProxyTarget,
      '/health': apiProxyTarget,
    },
  },
  preview: {
    proxy: {
      '/api': apiProxyTarget,
      '/health': apiProxyTarget,
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules')) {
            if (id.includes('@xyflow') || id.includes('/d3-') || id.includes('\\d3-') || id.includes('zustand')) {
              return 'vendor-xyflow';
            }
            if (id.includes('lucide-react')) return 'vendor-icons';
            if (
              id.includes('react-dom') ||
              id.includes('/react/') ||
              id.includes('\\react\\') ||
              id.includes('scheduler') ||
              id.includes('use-sync-external-store')
            ) {
              return 'vendor-react';
            }
            return undefined;
          }
          if (id.includes('/src/utils/builtinOverlays') || id.includes('\\src\\utils\\builtinOverlays') ||
              id.includes('/src/utils/overlayEngine') || id.includes('\\src\\utils\\overlayEngine')) {
            return 'engine-overlays';
          }
          if (id.includes('/src/utils/simulationContract') || id.includes('\\src\\utils\\simulationContract') ||
              id.includes('/src/utils/simulationTimeline') || id.includes('\\src\\utils\\simulationTimeline')) {
            return 'engine-simulation';
          }
          if (id.includes('/src/utils/blueprints') || id.includes('\\src\\utils\\blueprints')) {
            return 'engine-blueprints';
          }
          return undefined;
        },
      },
    },
  },
});
