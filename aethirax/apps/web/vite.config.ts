import { reactRouter } from '@react-router/dev/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [tailwindcss(), reactRouter()],
  build: {
    // Inline nothing: every script and stylesheet is a same-origin file the CSP allows by host.
    assetsInlineLimit: 0,
  },
  server: { port: 3000, strictPort: true },
});
