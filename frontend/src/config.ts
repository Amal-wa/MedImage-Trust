import etablissements from './config/etablissements.json'

/**
 * Configuration d'exécution. Les origines api et iam se déduisent du nom d'hôte de la PWA (www.<domaine> →
 * api.<domaine>, iam.<domaine>), comme dans scripts/wildfly/*.properties ; un build peut les fixer par
 * VITE_API_ORIGIN et VITE_IAM_ORIGIN ('self' = origine de la PWA, utilisé par les mocks).
 */
export interface AppConfig {
  readonly apiOrigin: string
  readonly iamOrigin: string
  readonly clientId: string
  readonly redirectUri: string
}

export interface Etablissement {
  readonly id: string
  readonly libelle: string
}

/** Établissements proposés à la connexion (paramètre tenant d'iam) : fichier de build, données synthétiques. */
export const ETABLISSEMENTS: readonly Etablissement[] = etablissements

function derive(sub: string): string {
  const host = window.location.hostname
  const base = host.startsWith('www.') ? host.slice(4) : host
  const port = window.location.port ? `:${window.location.port}` : ''
  return `${window.location.protocol}//${sub}.${base}${port}`
}

function origin(value: string | undefined, sub: string): string {
  if (value === 'self') return window.location.origin
  if (value) return value.replace(/\/+$/, '')
  return derive(sub)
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
