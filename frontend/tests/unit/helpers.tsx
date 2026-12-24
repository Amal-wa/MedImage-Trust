import { render } from '@testing-library/react'
import { setupServer } from 'msw/node'
import type { ReactElement } from 'react'
import { MemoryRouter } from 'react-router'
import { vi } from 'vitest'
import { AppRoutes } from '../../src/App'
import { ReauthDialog } from '../../src/auth/ReauthDialog'
import { completeLogin, purgeLocal, startLogin } from '../../src/auth/session'
import { wireSession } from '../../src/auth/wiring'
import { getConfig } from '../../src/config'
import { createApiHandlers, resetMockDb } from '../../src/mocks/apiHandlers'
import { createIamHandlers } from '../../src/mocks/iamHandlers'
import { DEMO_PASSWORD, DEMO_TOTP, MockIam, MOCK_USERS } from '../../src/mocks/iamCore'

/** Environnement de test : API et iam simulés par MSW (msw/node), mêmes mocks que le mode « mock ». */
export const cfg = getConfig()
export let iam = new MockIam(Date.now, undefined, cfg.iamOrigin)
let iamHandlers = createIamHandlers(cfg.iamOrigin, iam)
export const server = setupServer()

export function resetMocks(): void {
  iam = new MockIam(Date.now, undefined, cfg.iamOrigin)
  iamHandlers = createIamHandlers(cfg.iamOrigin, iam)
  resetMockDb()
  server.resetHandlers(...createApiHandlers(cfg.apiOrigin, { isLive: (t) => iam.isLive(t) }), ...iamHandlers.handlers)
}

export function hasRefreshCookie(): boolean {
  return iamHandlers.hasRefreshCookie()
}

export type MockUserName = keyof typeof MOCK_USERS

/** Connexion complète par le flux réel : PKCE, formulaire vers /oauth/authorize, retour, échange du code. */
export async function loginAs(user: MockUserName | `${MockUserName}.ancien`): Promise<void> {
  const base = user.replace('.ancien', '') as MockUserName
  let fields: Record<string, string> = {}
  await startLogin(
    { tenant: MOCK_USERS[base]!.tenant, username: user, password: DEMO_PASSWORD, totp: DEMO_TOTP },
    (_action, f) => {
      fields = f
    },
  )
  const r = iam.authorize(new URLSearchParams(fields))
  if (!r.location) throw new Error(`authorize : ${r.status}`)
  const res = await completeLogin(new URL(r.location).search)
  if (!res.ok) throw new Error(`connexion refusée : ${res.reason}`)
}

export async function logoutLocal(): Promise<void> {
  await purgeLocal()
}

export function renderAt(path: string, extra?: ReactElement) {
  wireSession()
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppRoutes />
      <ReauthDialog />
      {extra}
    </MemoryRouter>,
  )
}

/** Fichier DICOM synthétique : marqueur ASCII en tête (scénarios des mocks), préambule et « DICM ». */
export function dicomFile(marker = 'SYNTHETIQUE', name = 'synthetique.dcm'): File {
  const bytes = new Uint8Array(256)
  bytes.set(new TextEncoder().encode(marker))
  bytes.set(new TextEncoder().encode('DICM'), 128)
  return new File([bytes], name, { type: 'application/dicom' })
}

const pending = new Set<string>()

/** Suit les requêtes en cours du test ; à appeler avant chaque test (setup.ts). */
export function trackRequests(): void {
  pending.clear()
  server.events.on('request:start', ({ requestId }) => {
    pending.add(requestId)
  })
  server.events.on('request:end', ({ requestId }) => {
    pending.delete(requestId)
  })
}

/** Attend la fin des requêtes en cours, y compris celles qu'une réponse déclenche. Horloge réelle ; échec après 5 s. */
export async function requestsSettled(): Promise<void> {
  vi.useRealTimers()
  const deadline = performance.now() + 5_000
  for (let quiet = 0; quiet < 2; quiet = pending.size === 0 ? quiet + 1 : 0) {
    if (performance.now() > deadline) throw new Error(`${pending.size} requête(s) encore en cours à la fin du test`)
    await new Promise((r) => setTimeout(r, 0))
  }
}

/** Requêtes vues par le serveur simulé (méthode et chemin). */
export function recordRequests(): { method: string; url: string; headers: Headers }[] {
  const seen: { method: string; url: string; headers: Headers }[] = []
  server.events.on('request:start', ({ request }) => {
    seen.push({ method: request.method, url: request.url, headers: request.headers })
  })
  return seen
}
