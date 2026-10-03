import type { Config } from '@react-router/dev/config';

export default {
  appDirectory: 'app',
  ssr: true,
  // Server-side rendering only: no prerendered pages, no SPA fallback.
  prerender: false,
  // React Router v8 behaviour adopted early. Still to migrate (deliberately):
  // v8_middleware (the load context becomes a RouterContextProvider) and
  // v8_passThroughRequests (loaders would see raw `.data` URLs).
  future: {
    v8_splitRouteModules: true,
    v8_trailingSlashAwareDataRequests: true,
    v8_viteEnvironmentApi: true,
  },
} satisfies Config;
