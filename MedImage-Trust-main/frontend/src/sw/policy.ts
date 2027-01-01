/**
 * Politique du service worker (SEC04, SEC-W01, MT19), reprise par vite.config.ts (Workbox generateSW).
 * Précache : app shell seul (HTML, JS, CSS, manifeste), aucune image. Réseau seul, sans cache HTTP (no-store) :
 * /api, toute autre origine (api, iam) et toutes les images.
 * La fonction est sérialisée par Workbox dans sw.js : elle ne doit dépendre d'aucune variable extérieure.
 */
export const PRECACHE_GLOBS = ['**/*.{js,css,html,webmanifest}']

export function isNetworkOnly(ctx: { url: URL; request: Request; sameOrigin: boolean }): boolean {
  return !ctx.sameOrigin || ctx.url.pathname.startsWith('/api/') || ctx.request.destination === 'image'
}
