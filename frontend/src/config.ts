/**
 * Configuration d'exécution. Les origines api et iam se déduisent du nom d'hôte de la PWA (www.<domaine> →
 * api.<domaine>, iam.<domaine>), comme dans scripts/wildfly/*.properties ; un build peut les fixer par
 * VITE_API_ORIGIN et VITE_IAM_ORIGIN ('self' = origine de la PWA, utilisé par les mocks).
 * Hors du mode mock, les origines sont toujours en https: (F-L9) : une origine http: est refusée.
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
