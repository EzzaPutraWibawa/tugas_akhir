import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: path.resolve(__dirname, 'client'),
  plugins: [react(), tailwindcss()],
  build: {
    outDir: path.resolve(__dirname, 'dist'),
    emptyOutDir: true
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:3000',
      '/ws': { target: 'ws://localhost:3000', ws: true },
      '/webhook': 'http://localhost:3000',
      '/install.sh': 'http://localhost:3000',
      '/install.ps1': 'http://localhost:3000',
      '/attack.sh': 'http://localhost:3000',
      '/attack.ps1': 'http://localhost:3000',
      '/attack-fleet.sh': 'http://localhost:3000',
      '/agent': 'http://localhost:3000',
      '/node-guard': 'http://localhost:3000'
    }
  }
});
