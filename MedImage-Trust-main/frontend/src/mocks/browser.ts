import { setupWorker } from 'msw/browser'
import { getConfig } from '../config'
import { installMockDefaultPolicy } from '../sw/trustedTypes'
import { createApiHandlers } from './apiHandlers'

/**
 * Mode « mock » seulement (npm run dev:mock, build:mock, Playwright) : l'API métier est simulée par MSW dans le
 * navigateur ; iam est simulé par le serveur Vite (mock-server/iamPlugin.ts), car la connexion passe par une vraie
 * navigation de formulaire que MSW n'intercepte pas. Jamais importé par le build de production.
 */
export async function startMocks(): Promise<void> {
  // CSP Trusted Types : MSW enregistre son worker par une chaîne ; seule /mockServiceWorker.js est acceptée.
  installMockDefaultPolicy()
  const worker = setupWorker(...createApiHandlers(getConfig().apiOrigin))
  await worker.start({ onUnhandledFrame: 'bypass', quiet: true })
}
