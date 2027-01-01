import { readClaims, type Claims } from './claims'

/**
 * Jeton d'accès PASETO (5 min) gardé UNIQUEMENT en mémoire, dans ce module (SEC02) : jamais dans localStorage,
 * sessionStorage, IndexedDB, Cache Storage, un cookie lisible ni une URL. Un rechargement de page le perd :
 * la session est alors rétablie par le cookie HttpOnly de rafraîchissement d'iam (session.ts).
 */
export interface Session {
  readonly token: string
  readonly claims: Claims
}

let current: Session | null = null
const listeners = new Set<() => void>()

function emit(): void {
  for (const l of listeners) l()
}

export function setAccessToken(token: string): Session {
  current = { token, claims: readClaims(token) }
  emit()
  return current
}

export function clearAccessToken(): void {
  if (current === null) return
  current = null
  emit()
}

export function getAccessToken(): string | null {
  return current?.token ?? null
}

export function getSession(): Session | null {
  return current
}

export function subscribe(l: () => void): () => void {
  listeners.add(l)
  return () => listeners.delete(l)
}
