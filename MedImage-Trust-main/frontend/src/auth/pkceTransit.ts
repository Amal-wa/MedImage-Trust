/**
 * Transit du vérificateur PKCE et du state à travers la navigation de connexion (écart documenté dans README.md).
 *
 * iam reçoit l'identification par un formulaire POST /oauth/authorize et répond 303 vers la redirect_uri : un fetch
 * ne peut pas suivre cette redirection (requête redirigée avec Origin: null, refusée par CORS), d'où une navigation
 * de premier niveau qui recharge la PWA et efface la mémoire. Le vérificateur (jamais le jeton, jamais le mot de
 * passe) passe donc par sessionStorage, sous une seule clé, pour au plus 10 minutes ; il est lu une seule fois et
 * effacé au retour (take). C'est le SEUL usage du stockage du navigateur dans la PWA (règle ESLint).
 */
const KEY = 'mit.pkce'
const MAX_AGE_MS = 10 * 60 * 1000

export interface Transit {
  verifier: string
  state: string
}

export function putTransit(t: Transit, now: number = Date.now()): void {
  sessionStorage.setItem(KEY, JSON.stringify({ v: t.verifier, s: t.state, at: now }))
}

export function takeTransit(now: number = Date.now()): Transit | null {
  const raw = sessionStorage.getItem(KEY)
  sessionStorage.removeItem(KEY)
  if (!raw) return null
  try {
    const o = JSON.parse(raw) as { v?: unknown; s?: unknown; at?: unknown }
    if (typeof o.v !== 'string' || typeof o.s !== 'string' || typeof o.at !== 'number') return null
    if (now - o.at > MAX_AGE_MS || now < o.at) return null
    return { verifier: o.v, state: o.s }
  } catch {
    return null
  }
}

export function clearTransit(): void {
  sessionStorage.removeItem(KEY)
}
