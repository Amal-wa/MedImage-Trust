/**
 * Configuration d'exécution. Les origines api et iam se déduisent du nom d'hôte de la PWA (www.<domaine> →
 * api.<domaine>, iam.<domaine>), comme dans scripts/wildfly/*.properties ; un build peut les fixer par
 * VITE_API_ORIGIN et VITE_IAM_ORIGIN ('self' = origine de la PWA, utilisé par les mocks).
 * Hors du mode mock, les origines sont toujours en https: une origine http: est refusée, le jeton y circulerait en clair.
 */
export interface AppConfig {
  readonly apiOrigin: string
  readonly iamOrigin: string
  readonly clientId: string
  readonly redirectUri: string
}

export type { Etablissement } from './config/etablissements'

const MOCK = import.meta.env.MODE === 'mock'

function derive(sub: string): string {
  const host = window.location.hostname
  const base = host.startsWith('www.') ? host.slice(4) : host
  const port = window.location.port ? `:${window.location.port}` : ''
  const protocol = MOCK ? window.location.protocol : 'https:'
  return `${protocol}//${sub}.${base}${port}`
}

function origin(value: string | undefined, sub: string): string {
  let o: string
  if (value === 'self') o = window.location.origin
  else if (value) o = value.replace(/\/+$/, '')
  else o = derive(sub)
  if (!MOCK && !o.startsWith('https://')) throw new Error(`origine ${sub} refusée : https exigé`)
  return o
}

export function getConfig(): AppConfig {
  const env = import.meta.env
  return {
    apiOrigin: origin(env.VITE_API_ORIGIN, 'api'),
    iamOrigin: origin(env.VITE_IAM_ORIGIN, 'iam'),
    clientId: env.VITE_CLIENT_ID || 'medimage-pwa',
    redirectUri: `${window.location.origin}/connexion/retour`,
  }
}

/** Parties d'une adresse de page utiles à la redirection canonique. */
export interface PageLocation {
  readonly hostname: string
  readonly port: string
  readonly pathname: string
  readonly search: string
  readonly hash: string
}

/**
 * Origine canonique de la PWA : https://www.<domaine>. iam n'accepte que cette origine (redirect_uri enregistrée
 * https://www.<domaine>/connexion/retour, medimage.iam.allowed-origins, CORS d'api et d'iam). Une page ouverte sur le
 * domaine nu (ou un autre nom du même site) ne pourrait pas se connecter : elle est renvoyée vers www, même chemin.
 * Rien à faire sur www, sur un nom sans point (localhost) ou une adresse IP, ni en mode mock.
 */
export function canonicalLocation(loc: PageLocation, mock: boolean = MOCK): string | null {
  const host = loc.hostname.toLowerCase()
  if (mock || host.startsWith('www.') || !host.includes('.') || /^[0-9.]+$/.test(host) || host.includes(':')) {
    return null
  }
  const port = loc.port ? `:${loc.port}` : ''
  return `https://www.${host}${port}${loc.pathname}${loc.search}${loc.hash}`
}
