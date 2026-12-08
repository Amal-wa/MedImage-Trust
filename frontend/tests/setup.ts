import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterAll, afterEach, beforeAll, beforeEach } from 'vitest'
import { purgeLocal } from '../src/auth/session'
import { resetMocks, server } from './unit/helpers'

// <dialog> : jsdom n'implémente pas showModal/close (ReauthDialog se replie sur l'attribut open).
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
beforeEach(() => resetMocks())
afterEach(async () => {
  cleanup()
  server.events.removeAllListeners()
  await purgeLocal()
  sessionStorage.clear()
})
afterAll(() => server.close())
