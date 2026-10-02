import type { Config } from '@react-router/dev/config';

export default {
  appDirectory: 'app',
  ssr: true,
  // Server-side rendering only: no prerendered pages, no SPA fallback.
  prerender: false,
} satisfies Config;
