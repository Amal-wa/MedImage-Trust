import { useSyncExternalStore } from 'react'
import type { Role } from '../api/types'
import { getSession, subscribe, type Session } from './tokenStore'

export function useSession(): Session | null {
  return useSyncExternalStore(subscribe, getSession, getSession)
}

/** Vrai si la session porte l'un des rôles. Affichage seulement : le contrôle réel est côté serveur (SEC03). */
export function hasRole(session: Session | null, roles: readonly Role[]): boolean {
  return !!session && session.claims.roles.some((r) => roles.includes(r))
}
