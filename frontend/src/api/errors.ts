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
  | 'second_person_required'
  | 'degraded_forbidden'
  | 'recipient_limit'
  | 'burned_in_forbidden'
  | 'unmarked_reason_required'
  | 'unmarked_forbidden'
  | 'attestation_required'
  | 'login_taken'
  | 'roles_forbidden'
  | 'own_account'
  | 'not_configured'
  | 'rate_limited'
  | 'import_quota'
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
  second_person_required: "Votre établissement demande qu'une autre personne valide cette image.",
  degraded_forbidden: 'Votre établissement interdit l’émission de copies non marquées.',
  recipient_limit: 'Cette image a déjà le nombre maximal de destinataires.',
  burned_in_forbidden: 'Votre établissement n’autorise pas la copie non marquée de cette image : elle peut montrer du texte ou une zone utile masquée.',
  unmarked_reason_required: 'Indiquez la raison de l’émission de cette copie non marquée.',
  unmarked_forbidden: 'Aucune copie non marquée n’est possible pour cette image. Importez-la de nouveau.',
  attestation_required: 'Regardez l’aperçu et attestez qu’aucun texte n’y est visible.',
  login_taken: 'Cet identifiant est déjà pris dans votre établissement.',
  roles_forbidden: 'Un administrateur ne peut avoir aucun autre rôle.',
  own_account: 'Vous ne pouvez pas modifier votre propre compte.',
  not_configured: 'Service non configuré : une clé de chiffrement manque. Prévenez votre administrateur.',
  rate_limited: 'Vous avez fait trop de demandes en peu de temps. Celle-ci n’a pas été traitée.',
  import_quota: 'Le quota d’import de la journée est atteint, pour vous ou pour votre établissement. Le fichier n’a pas été importé.',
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

const HEURE = 3600
const JOUR = 86_400

/**
 * Valeur de Retry-After (secondes ou date HTTP) en secondes, bornée à `max` (1 h ; un quota quotidien attend jusqu'à un jour) ;
 * undefined si absente ou illisible.
 */
export function parseRetryAfter(value: string | null, now: number = Date.now(), max: number = HEURE): number | undefined {
  if (!value) return undefined
  const v = value.trim()
  if (/^\d{1,12}$/.test(v)) return Math.min(max, Math.max(1, Number(v)))
  const date = Date.parse(v)
  if (Number.isNaN(date)) return undefined
  return Math.min(max, Math.max(1, Math.ceil((date - now) / 1000)))
}

/** Délai d'une erreur qui en a un : saturation, limite du compte, quota de la journée. */
export function retryAfterOf(kind: ApiErrorKind, header: string | null): number | undefined {
  if (kind === 'import_quota') return parseRetryAfter(header, undefined, JOUR)
  return kind === 'busy' || kind === 'rate_limited' ? parseRetryAfter(header) : undefined
}

/** Problèmes précisés par leur type (core, Problems) ; le statut doit aussi correspondre. */
const KIND_BY_TYPE: Record<string, { status: number; kind: ApiErrorKind }> = {
  'urn:medimage:problem:service-not-configured': { status: 503, kind: 'not_configured' },
  'urn:medimage:problem:second-person-required': { status: 409, kind: 'second_person_required' },
  'urn:medimage:problem:degraded-mode-forbidden': { status: 409, kind: 'degraded_forbidden' },
  'urn:medimage:problem:recipient-limit': { status: 409, kind: 'recipient_limit' },
  'urn:medimage:problem:burned-in-forbidden': { status: 409, kind: 'burned_in_forbidden' },
  'urn:medimage:problem:unmarked-reason-required': { status: 409, kind: 'unmarked_reason_required' },
  'urn:medimage:problem:unmarked-copy-forbidden': { status: 409, kind: 'unmarked_forbidden' },
  'urn:medimage:problem:attestation-required': { status: 409, kind: 'attestation_required' },
  'urn:medimage:problem:rate-limited': { status: 429, kind: 'rate_limited' },
  'urn:medimage:problem:import-quota-exceeded': { status: 429, kind: 'import_quota' },
  'urn:medimage:problem:login-taken': { status: 409, kind: 'login_taken' },
  'urn:medimage:problem:role-combination-forbidden': { status: 409, kind: 'roles_forbidden' },
  'urn:medimage:problem:own-account': { status: 409, kind: 'own_account' },
}

export function kindForProblem(status: number, type: string | undefined): ApiErrorKind {
  const known = type !== undefined && Object.hasOwn(KIND_BY_TYPE, type) ? KIND_BY_TYPE[type] : undefined
  return known?.status === status ? known.kind : kindForStatus(status)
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

/** Problème RFC 9457 réduit aux seuls champs utilisés : type (comparé à une liste fermée) et correlationId. */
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
