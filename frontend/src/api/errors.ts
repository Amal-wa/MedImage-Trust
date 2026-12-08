/**
 * Erreurs d'API présentées à l'utilisateur (RFC 9457, SEC07, SEC-P01) : seul un message générique fixé ici et
 * l'identifiant de corrélation sont affichés. Les champs `title`, `detail` ou tout autre texte du serveur ne sont
 * jamais repris (aucune trace, chemin, nom de patient ni attribut DICOM ne peut donc s'afficher).
 * 403 et 404 donnent la même erreur `not_found` (SEC03 : ressource interdite = ressource inexistante).
 */
export type ApiErrorKind =
  | 'not_found'
  | 'busy'
  | 'unauthenticated'
  | 'reauth_required'
  | 'timeout'
  | 'network'
  | 'invalid'
  | 'conflict'
  | 'too_large'
  | 'rejected'
  | 'server'

export const GENERIC_MESSAGES: Record<ApiErrorKind, string> = {
  not_found: 'Ressource introuvable.',
  busy: 'Le service est momentanément saturé.',
  unauthenticated: 'Votre session a expiré. Veuillez vous reconnecter.',
  reauth_required: 'Une nouvelle authentification est nécessaire pour cette action.',
  timeout: 'Le délai de la requête est dépassé.',
  network: 'Service indisponible. Réessayez plus tard.',
  invalid: 'La demande est invalide.',
  conflict: "L'opération est impossible dans l'état actuel.",
  too_large: 'Le fichier dépasse la taille autorisée.',
  rejected: 'Le fichier ou la demande a été refusé par le serveur.',
  server: 'Une erreur est survenue côté serveur.',
}

const CORRELATION = /^[A-Za-z0-9-]{1,64}$/

export class ApiError extends Error {
  readonly kind: ApiErrorKind
  readonly status: number | undefined
  readonly correlationId: string | undefined
  /** Délai en secondes avant un nouvel essai (429/503, SEC08). */
  readonly retryAfter: number | undefined

  constructor(kind: ApiErrorKind, opts: { status?: number; correlationId?: string | null; retryAfter?: number } = {}) {
    super(GENERIC_MESSAGES[kind])
    this.name = 'ApiError'
    this.kind = kind
    this.status = opts.status
    this.correlationId = opts.correlationId && CORRELATION.test(opts.correlationId) ? opts.correlationId : undefined
    this.retryAfter = opts.retryAfter
  }
}

/** Valeur de Retry-After (secondes ou date HTTP) en secondes, bornée à 1 h ; undefined si absente ou illisible. */
export function parseRetryAfter(value: string | null, now: number = Date.now()): number | undefined {
  if (!value) return undefined
  const v = value.trim()
  if (/^\d{1,12}$/.test(v)) return Math.min(3600, Math.max(1, Number(v)))
  const date = Date.parse(v)
  if (Number.isNaN(date)) return undefined
  return Math.min(3600, Math.max(1, Math.ceil((date - now) / 1000)))
}

export function kindForStatus(status: number): ApiErrorKind {
  if (status === 403 || status === 404) return 'not_found'
  if (status === 429 || status === 503) return 'busy'
  if (status === 401) return 'unauthenticated'
  if (status === 400) return 'invalid'
  if (status === 409) return 'conflict'
  if (status === 413) return 'too_large'
  if (status === 415 || status === 422) return 'rejected'
  return 'server'
}

/** Problème RFC 9457 réduit aux seuls champs utilisés : type (pour la ré-authentification) et correlationId. */
export interface ProblemFields {
  type: string | undefined
  correlationId: string | undefined
}

export async function readProblem(res: Response): Promise<ProblemFields> {
  const header = res.headers.get('X-Correlation-ID') ?? undefined
  const ct = res.headers.get('Content-Type') ?? ''
  if (!/application\/(problem\+)?json/i.test(ct)) return { type: undefined, correlationId: header }
  try {
    const body: unknown = await res.json()
    if (body && typeof body === 'object') {
      const o = body as Record<string, unknown>
      return {
        type: typeof o.type === 'string' ? o.type : undefined,
        correlationId: typeof o.correlationId === 'string' ? o.correlationId : header,
      }
    }
  } catch {
    // corps illisible : on garde l'en-tête
  }
  return { type: undefined, correlationId: header }
}
