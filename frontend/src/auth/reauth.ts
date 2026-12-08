import { ApiError } from '../api/errors'
import { needsReauth } from './session'

/**
 * Ré-authentification avant une action critique (SEC02, RFC 9470) : si auth_time date de plus de 5 min, ou si le
 * serveur répond 401 reauthentication-required, la fenêtre ReauthDialog s'ouvre ; l'action est rejouée une seule
 * fois après succès (jamais de boucle).
 */
export class ReauthCancelled extends Error {
  constructor() {
    super('Action annulée : nouvelle authentification non effectuée.')
    this.name = 'ReauthCancelled'
  }
}

interface Pending {
  resolve: () => void
  reject: (e: Error) => void
}

let pending: Pending | null = null
const listeners = new Set<() => void>()

function emit(): void {
  for (const l of listeners) l()
}

export function subscribeReauth(l: () => void): () => void {
  listeners.add(l)
  return () => listeners.delete(l)
}

export function isReauthOpen(): boolean {
  return pending !== null
}

export function requestReauth(): Promise<void> {
  if (pending) pending.reject(new ReauthCancelled())
  return new Promise<void>((resolve, reject) => {
    pending = { resolve, reject }
    emit()
  })
}

export function resolveReauth(): void {
  const p = pending
  pending = null
  emit()
  p?.resolve()
}

export function cancelReauth(): void {
  const p = pending
  pending = null
  emit()
  p?.reject(new ReauthCancelled())
}

export async function withRecentAuth<T>(action: () => Promise<T>, now: () => number = Date.now): Promise<T> {
  if (needsReauth(now())) await requestReauth()
  try {
    return await action()
  } catch (e) {
    if (e instanceof ApiError && e.kind === 'reauth_required') {
      await requestReauth()
      return action()
    }
    throw e
  }
}
