import '@testing-library/jest-dom/vitest'
import { cleanup, configure } from '@testing-library/react'
import { afterAll, afterEach, beforeAll, beforeEach } from 'vitest'
import { purgeLocal } from '../src/auth/session'
import { requestsSettled, resetMocks, server, trackRequests } from './unit/helpers'

// Attente d'un élément : 1 s par défaut, trop court sur une machine chargée. Un élément absent échoue toujours.
configure({ asyncUtilTimeout: 5_000 })

// <dialog> : jsdom n'implémente pas showModal/close (ReauthDialog se replie sur l'attribut open).
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
beforeEach(() => {
  resetMocks()
  trackRequests()
})
afterEach(async () => {
  cleanup()
  // Écran démonté, requêtes parties : leurs réponses arrivent ici, pas dans le test suivant.
  await requestsSettled()
  server.events.removeAllListeners()
  await purgeLocal()
  sessionStorage.clear()
})
afterAll(() => server.close())
