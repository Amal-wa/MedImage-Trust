import { scriptUrlPolicy } from './trustedTypes'

/**
 * Enregistrement du service worker généré par vite-plugin-pwa (Workbox, voir vite.config.ts) : précache de l'app
 * shell seul ; /api, iam et toutes les images en réseau seul (SEC04, SEC-W01, MT19). Fichier externe : aucun script
 * inline (CSP). L'URL passe par une politique Trusted Types qui n'accepte que /sw.js.
 */
export function registerServiceWorker(): void {
  if (!('serviceWorker' in navigator) || !import.meta.env.PROD) return
  window.addEventListener('load', () => {
    try {
      const url = scriptUrlPolicy('medimage-sw', ['/sw.js'])('/sw.js')
      void navigator.serviceWorker.register(url, { scope: '/' }).catch(() => {
        // sans service worker, la PWA fonctionne en ligne
      })
    } catch {
      // Trusted Types indisponible ou politique refusée : la PWA fonctionne en ligne, sans service worker
    }
  })
}
