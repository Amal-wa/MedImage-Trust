import { getConfig } from '../config'
import { getAccessToken } from '../auth/tokenStore'
import { ApiError, kindForProblem, readProblem, retryAfterOf } from './errors'

/** Type du problème renvoyé par core (Problems.REAUTHENTICATION_REQUIRED) pour une authentification trop ancienne. */
export const REAUTH_PROBLEM = 'urn:medimage:problem:reauthentication-required'

export const DEFAULT_TIMEOUT_MS = 30_000

export interface ApiRequest {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  /** Corps JSON (sérialisé ici). */
  json?: unknown
  /** Corps brut (fichier DICOM). */
  body?: Blob
  headers?: Record<string, string>
  timeoutMs?: number
  accept?: string
  /** Hôte appelé : api (par défaut), ou iam pour les comptes. */
  host?: 'api' | 'iam'
}

type Handler = () => void
let unauthenticatedHandler: Handler = () => {}

/**
 * Appelé sur 401 (hors ré-authentification) quand le jeton refusé est celui de la session en cours : purge de la session
 * et retour à la connexion (SEC02).
 */
export function setUnauthenticatedHandler(h: Handler): void {
  unauthenticatedHandler = h
}

/** Construit un chemin d'API en encodant chaque segment variable. */
export function apiPath(strings: TemplateStringsArray, ...values: string[]): string {
  return strings.reduce((acc, s, i) => acc + s + (i < values.length ? encodeURIComponent(values[i] ?? '') : ''), '')
}

/**
 * Appel de l'API (hôte api, ou iam pour les comptes). Jeton en en-tête Authorization (jamais dans l'URL), cookie d'empreinte par
 * credentials: 'include', cache: 'no-store' (SEC04). Les erreurs deviennent des ApiError (SEC07).
 * Aucun rafraîchissement n'est tenté sur 401 : le jeton est rafraîchi avant son expiration par la session ; un 401
 * signifie une session révoquée ou invalide, d'où le retour direct à la connexion, sans boucle.
 */
export async function apiFetch(path: string, req: ApiRequest = {}): Promise<Response> {
  if (!path.startsWith('/') || path.startsWith('//')) throw new Error('chemin d’API invalide')
  const { apiOrigin, iamOrigin } = getConfig()
  const headers = new Headers(req.headers)
  headers.set('Accept', req.accept ?? 'application/json, application/problem+json')
  const token = getAccessToken()
  if (token) headers.set('Authorization', `Bearer ${token}`)
  let body: BodyInit | undefined
  if (req.json !== undefined) {
    headers.set('Content-Type', 'application/json')
    body = JSON.stringify(req.json)
  } else if (req.body) {
    body = req.body
  }
  let res: Response
  try {
    res = await fetch(req.host === 'iam' ? `${iamOrigin}${path}` : `${apiOrigin}/api${path}`, {
      method: req.method ?? 'GET',
      headers,
      body,
      credentials: 'include',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(req.timeoutMs ?? DEFAULT_TIMEOUT_MS),
    })
  } catch (e) {
    const name = e instanceof DOMException ? e.name : ''
    throw new ApiError(name === 'TimeoutError' ? 'timeout' : 'network')
  }
  if (res.ok) return res
  const problem = await readProblem(res)
  if (res.status === 401) {
    const challenge = res.headers.get('WWW-Authenticate') ?? ''
    if (problem.type === REAUTH_PROBLEM || challenge.includes('insufficient_user_authentication')) {
      throw new ApiError('reauth_required', { status: 401, correlationId: problem.correlationId ?? null })
    }
    // Réponse tardive à un ancien jeton (session fermée, ou jeton renouvelé entre-temps) : l'appel échoue, mais elle ne dit
    // rien de la session en cours, qui reste ouverte. Un jeton courant refusé la ferme toujours.
    if (token !== null && token === getAccessToken()) unauthenticatedHandler()
    throw new ApiError('unauthenticated', { status: 401, correlationId: problem.correlationId ?? null })
  }
  const kind = kindForProblem(res.status, problem.type)
  throw new ApiError(kind, {
    status: res.status,
    correlationId: problem.correlationId ?? null,
    retryAfter: retryAfterOf(kind, res.headers.get('Retry-After')),
  })
}

export async function apiJson<T>(path: string, req: ApiRequest = {}): Promise<T> {
  const res = await apiFetch(path, req)
  return (await res.json()) as T
}

export async function apiBlob(path: string, accept: string): Promise<Blob> {
  const res = await apiFetch(path, { accept })
  return res.blob()
}

/**
 * Suivi d'un traitement asynchrone (SEC-R02) : GET répété tant que `pending` est vrai. Lecture refusée un moment (limite du
 * compte, serveur occupé) : le traitement continue sur le serveur, donc le suivi attend le délai demandé puis reprend.
 */
export async function poll<T>(
  path: string,
  pending: (v: T) => boolean,
  opts: { intervalMs?: number; maxAttempts?: number } = {},
): Promise<T> {
  const interval = opts.intervalMs ?? 1000
  const max = opts.maxAttempts ?? 120
  for (let i = 0; i < max; i++) {
    let wait = interval
    try {
      const v = await apiJson<T>(path)
      if (!pending(v)) return v
    } catch (e) {
      if (!(e instanceof ApiError) || e.retryAfter === undefined) throw e
      wait = e.retryAfter * 1000
      i += Math.floor(wait / interval) // la durée totale du suivi ne change pas
    }
    await new Promise((r) => setTimeout(r, wait))
  }
  throw new ApiError('timeout')
}
