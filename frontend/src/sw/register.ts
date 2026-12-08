/**
 * Enregistrement du service worker généré par vite-plugin-pwa (Workbox, voir vite.config.ts) : précache de l'app
 * shell seul ; /api, iam et toutes les images en réseau seul (SEC04, SEC-W01, MT19). Fichier externe : aucun script
 * inline (CSP).
 */
export function registerServiceWorker(): void {
  if (!('serviceWorker' in navigator) || !import.meta.env.PROD) return
  window.addEventListener('load', () => {
    void navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {
      // sans service worker, la PWA fonctionne en ligne
    })
  })
}
