import react from '@vitejs/plugin-react'
import { msw } from 'msw/vite'
import { defineConfig, loadEnv, type PluginOption } from 'vite'
import { VitePWA } from 'vite-plugin-pwa'
import { mockIamPlugin } from './mock-server/iamPlugin.ts'
import { previewHeaders, type Origins } from './security/headers.ts'
import { isNetworkOnly, PRECACHE_GLOBS } from './src/sw/policy.ts'

/** Ports fixes : la CSP de `vite preview` nomme les origines api et iam déduites de l'hôte, en https seulement. */
export const PREVIEW_PORT = 4173
export const MOCK_PREVIEW_PORT = 4174

function previewOrigins(env: Record<string, string>, port: number): Origins {
  const pick = (v: string | undefined, sub: string) =>
    v === 'self' ? "'self'" : v || `https://${sub}.localhost:${port}`
  return { api: pick(env.VITE_API_ORIGIN, 'api'), iam: pick(env.VITE_IAM_ORIGIN, 'iam') }
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_')
  const mock = mode === 'mock'
  const port = mock ? MOCK_PREVIEW_PORT : PREVIEW_PORT
  const plugins: PluginOption[] = [react()]
  if (mock) {
    // Mocks : worker MSW et iam simulé, jamais dans le build de production.
    plugins.push(msw({ mode: 'worker-only' }), mockIamPlugin())
  } else {
    plugins.push(
      VitePWA({
        strategies: 'generateSW',
        injectRegister: false, // enregistrement par src/sw/register.ts (pas de script inline, CSP)
        registerType: 'autoUpdate',
        filename: 'sw.js',
        includeManifestIcons: false,
        manifest: {
          name: 'MedImage-Trust',
          short_name: 'MedImage',
          lang: 'fr',
          start_url: '/',
          scope: '/',
          display: 'standalone',
          background_color: '#ffffff',
          theme_color: '#0b5cad',
          icons: [{ src: '/icone.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' }],
        },
        workbox: {
          // SEC04, SEC-W01, MT19 : précache de l'app shell SEUL (HTML, JS, CSS, manifeste) ; aucune image.
          globPatterns: PRECACHE_GLOBS,
          globIgnores: ['**/mockServiceWorker.js'],
          navigateFallback: '/index.html',
          navigateFallbackDenylist: [/^\/api\//],
          cleanupOutdatedCaches: true,
          // Runtime Workbox inclus dans sw.js : aucun importScripts, que Trusted Types refuserait (CSP de sw.js).
          inlineWorkboxRuntime: true,
          clientsClaim: true,
          skipWaiting: true,
          // /api, iam, toute autre origine et toutes les images : réseau seul, jamais mis en cache (no-store).
          runtimeCaching: [
            {
              urlPattern: isNetworkOnly,
              handler: 'NetworkOnly',
              options: { fetchOptions: { cache: 'no-store' } },
            },
          ],
        },
      }),
    )
  }
  const headers = previewHeaders(previewOrigins(env, port))
  return {
    plugins,
    build: { target: 'es2022', sourcemap: false, outDir: mock ? 'dist-mock' : 'dist', emptyOutDir: true },
    server: { port: mock ? 5174 : 5173, strictPort: true },
    // En-têtes de sécurité appliqués par `vite preview` : les mêmes que le fichier Undertow (security/).
    preview: { port, strictPort: true, headers },
  }
})
