import { http, HttpResponse } from 'msw'
import type {
  Alerte,
  Analyse,
  ClePublique,
  CopieRecue,
  Destinataire,
  Emission,
  EvenementAudit,
  Image,
  MotifRevocation,
  Parametre,
  Protocole,
  Qualification,
  Role,
  Verification,
} from '../api/types'
import { regleCopie } from '../api/copieNonMarquee'
import { COMMENTAIRE_MAX, MOTIFS_REFUS_RONI, STATUTS } from '../api/types'
import { readClaims, type Claims } from '../auth/claims'
import { PREVIEW_PNG_BASE64, RONI_MASK_PNG_BASE64 } from './images'

/**
 * Mocks MSW de l'API métier (hôte api), conformes à openapi/medimage.yaml. Données synthétiques uniquement
 * (SEC-P02). Les rôles suivent l'annexe G ; toute combinaison absente répond par le même 404 qu'une ressource
 * inexistante (SEC03). Les opérations x-reauth exigent auth_time de moins de 5 min (SEC02, RFC 9470).
 *
 * Comportements déclenchés par le nom du fichier envoyé (tests de bout en bout) :
 *  - « non-marquable » à l'import : image non marquable (capacité insuffisante) ;
 *  - « sature » : 429 avec Retry-After: 7 (SEC08) ;
 *  - « altere » : le serveur renvoie un SHA-256 différent (SEC-F03) ;
 *  - « erreur » : 500 générique avec identifiant de corrélation (SEC07) ;
 *  - vérification « falsifie » / « revoquee » : non conforme ; analyse « fuite » : attribuée, « recadree » : incertaine ;
 *  - extraction « sans-jeton » : 404 (rien n'est restitué) ;
 *  - « deuxieme-personne » à l'import : une autre personne doit valider la RONI ;
 *  - « non-configure » à l'import : 503, établissement sans clé.
 */
const REAUTH_MAX_AGE_MS = 5 * 60 * 1000

const NO_STORE = { 'Cache-Control': 'no-store' }

// Au-delà des identifiants fixes d'IDS : leur fin, affichée à l'écran, reste unique.
let seq = 0x1000
function uuid(): string {
  seq++
  return `00000000-0000-4000-8000-${seq.toString(16).padStart(12, '0')}`
}

function correlation(): string {
  return `corr-${Math.random().toString(16).slice(2, 10)}`
}

export function problem(status: number, type = 'about:blank', extra: Record<string, string> = {}) {
  const correlationId = correlation()
  const titles: Record<number, string> = {
    400: 'Bad Request',
    401: 'Unauthorized',
    404: 'Not Found',
    409: 'Conflict',
    413: 'Content Too Large',
    422: 'Unprocessable Content',
    429: 'Too Many Requests',
    500: 'Internal Server Error',
    503: 'Service Unavailable',
  }
  return HttpResponse.json(
    { type, title: titles[status] ?? 'Error', status, correlationId },
    {
      status,
      headers: { ...NO_STORE, 'Content-Type': 'application/problem+json', 'X-Correlation-ID': correlationId, ...extra },
    },
  )
}

/** 404 identique pour « inexistant » et « interdit » (SEC03). */
const notFound = () => problem(404)

function ok<T>(body: T, status = 200, headers: Record<string, string> = {}) {
  return HttpResponse.json(body as never, { status, headers: { ...NO_STORE, ...headers } })
}

function png(b64: string) {
  const bin = atob(b64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
  return new HttpResponse(bytes, { status: 200, headers: { ...NO_STORE, 'Content-Type': 'image/png' } })
}

// --------------------------------------------------------------------------------------------- données

interface Db {
  images: Image[]
  analyseRestante: Map<string, number>
  /** Image dont l'importateur ne peut pas valider la RONI. */
  deuxiemePersonne: Map<string, string>
  emissions: Map<string, Emission & { cible: 'emise' | 'emise_degradee' }>
  verifications: Map<string, Verification>
  analyses: Map<string, Analyse>
  /** Dernière qualification par numéro d'alerte, pour la session simulée (BF10). */
  qualifications: Map<string, Qualification>
  parametres: Parametre[]
  cles: ClePublique[]
}

const SYN_SHA = 'a'.repeat(64)
export const IDS = {
  imgRoni: '10000000-0000-4000-8000-000000000001',
  imgNonMarquable: '10000000-0000-4000-8000-000000000002',
  imgMarquable2: '10000000-0000-4000-8000-000000000003',
  imgMarquable: '10000000-0000-4000-8000-000000000004',
  imgTexteIncruste: '10000000-0000-4000-8000-000000000005',
  imgOverlay: '10000000-0000-4000-8000-000000000006',
  destSpec: '20000000-0000-4000-8000-000000000001',
  destLabo: '20000000-0000-4000-8000-000000000002',
  protoAvecJeton: '30000000-0000-4000-8000-000000000001',
  protoSansJeton: '30000000-0000-4000-8000-000000000002',
  copieClinique: '40000000-0000-4000-8000-000000000001',
  copieRecherche: '40000000-0000-4000-8000-000000000002',
  copieHostile: '40000000-0000-4000-8000-000000000003',
} as const

export const XSS_LABEL = '<script>alert(1)</script>'

/** Les deux clés publiques d'un kid (points Ed25519 publics de la RFC 8032). */
function mockKey(kid: number, valideDu: string, etat: Pick<ClePublique, 'statut' | 'valideAu' | 'revoqueeLe' | 'motif'>): ClePublique[] {
  const cle = { kid, etablissement: 'Hôpital H1 (synthétique)', valideDu, ...etat }
  return [
    { ...cle, usage: 'signature_w', clePublique: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' },
    { ...cle, usage: 'ancrage_journal', clePublique: 'PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw' },
  ]
}

function freshDb(): Db {
  return {
    images: [
      {
        id: IDS.imgRoni,
        etat: 'roni_proposee',
        modalite: 'CT',
        lignes: 512,
        colonnes: 512,
        importeeLe: '2026-12-01T09:00:00Z',
        sha256: SYN_SHA,
        roni: { blocs: 1210, blocsRequis: 290, versionProfil: '4' },
      },
      {
        id: IDS.imgNonMarquable,
        etat: 'non_marquable',
        motifNonMarquable: 'capacite_insuffisante',
        modalite: 'MR',
        lignes: 256,
        colonnes: 256,
        importeeLe: '2026-12-01T09:05:00Z',
        sha256: SYN_SHA,
      },
      {
        id: IDS.imgMarquable2,
        etat: 'marquable',
        modalite: 'CR',
        lignes: 1024,
        colonnes: 1024,
        importeeLe: '2026-12-01T09:10:00Z',
        sha256: SYN_SHA,
      },
      {
        id: IDS.imgMarquable,
        etat: 'marquable',
        modalite: 'DX',
        lignes: 2048,
        colonnes: 2048,
        importeeLe: '2026-12-01T09:15:00Z',
        sha256: SYN_SHA,
        roni: { blocs: 5400, blocsRequis: 290, versionProfil: '4' },
      },
      {
        id: IDS.imgTexteIncruste,
        etat: 'non_marquable',
        motifNonMarquable: 'annotation_incrustee',
        modalite: 'MG',
        lignes: 640,
        colonnes: 480,
        importeeLe: '2026-12-01T08:55:00Z',
        sha256: SYN_SHA,
      },
      {
        id: IDS.imgOverlay,
        etat: 'non_marquable',
        motifNonMarquable: 'overlay_present',
        modalite: 'DX',
        lignes: 800,
        colonnes: 600,
        importeeLe: '2026-12-01T08:50:00Z',
        sha256: SYN_SHA,
      },
    ],
    analyseRestante: new Map(),
    deuxiemePersonne: new Map(),
    emissions: new Map(),
    verifications: new Map(),
    analyses: new Map(),
    qualifications: new Map(),
    parametres: [
      { cle: 'emission_degradee', valeur: 'oui', description: 'Autoriser l’émission d’une copie non marquée quand le marquage est impossible' },
      { cle: 'deuxieme_personne', valeur: 'non', description: 'Exiger que la RONI soit validée par une autre personne que celle qui a importé l’image' },
      { cle: 'texte_incruste', valeur: 'non', description: 'Autoriser, avec un motif à chaque demande, une copie non marquée si l’image porte une annotation ou un overlay, si sa zone utile est trop petite ou si sa RONI a été refusée (exige aussi l’émission dégradée)' },
      { cle: 'refus_copies_non_marquees', valeur: 'non', description: 'Refuser les copies non marquées envoyées à l’établissement' },
      { cle: 'import_fichiers_compte', valeur: '200', description: 'Fichiers importés par jour et par compte, au plus', minimum: 1, maximum: 2000 },
    ],
    cles: [
      ...mockKey(1001, '2026-01-01T00:00:00Z', { statut: 'revoquee', valideAu: '2026-06-01T00:00:00Z', revoqueeLe: '2026-06-01T00:00:00Z', motif: 'perte_de_controle' }),
      ...mockKey(1002, '2026-06-01T00:00:00Z', { statut: 'active' }),
    ],
  }
}

let db = freshDb()

const MOTIFS_REVOCATION: MotifRevocation[] = ['compromission', 'perte_de_controle', 'erreur_enregistrement', 'autre']

/** Nouvelle clé active, tirée par le serveur ; rend son kid. */
function newMockKey(): number {
  const kid = Math.max(...db.cles.map((k) => k.kid)) + 1
  db.cles.push(...mockKey(kid, new Date().toISOString(), { statut: 'active' }))
  return kid
}

export function resetMockDb(): void {
  db = freshDb()
}

/** Réglage de l'établissement simulé (tests). */
export function setMockParametre(cle: Parametre['cle'], valeur: string): void {
  const p = db.parametres.find((x) => x.cle === cle)
  if (p) p.valeur = valeur
}

/** Images de l'établissement en plus, pour essayer la pagination (tests). */
export function addMockImages(count: number): void {
  const base = db.images[db.images.length - 1]!
  for (let i = 0; i < count; i++) db.images.push({ ...base, id: uuid() })
}

const DESTINATAIRES: Destinataire[] = [
  { id: IDS.destSpec, libelle: 'Spécialiste B (synthétique)', etablissement: 'Hôpital H2', flux: 'clinique' },
  { id: IDS.destLabo, libelle: 'Laboratoire L1 (synthétique)', etablissement: 'Laboratoire L1', flux: 'recherche' },
]

const PROTOCOLES: Protocole[] = [
  { id: IDS.protoAvecJeton, libelle: 'Protocole synthétique P-01 (jeton autorisé)', laboratoireId: IDS.destLabo, jetonAutorise: true },
  { id: IDS.protoSansJeton, libelle: 'Protocole synthétique P-02 (sans jeton)', laboratoireId: IDS.destLabo, jetonAutorise: false },
]

const RECUES: (CopieRecue & { pour: Role })[] = [
  {
    id: IDS.copieClinique,
    flux: 'clinique',
    emetteur: 'Hôpital H1 (synthétique)',
    recueLe: '2026-12-02T10:00:00Z',
    modalite: 'CT',
    degradee: false,
    pour: 'specialiste',
  },
  {
    id: IDS.copieRecherche,
    flux: 'recherche',
    emetteur: 'Hôpital H1 (synthétique)',
    recueLe: '2026-12-02T11:00:00Z',
    modalite: 'DX',
    degradee: false,
    pour: 'chercheur',
  },
  {
    id: IDS.copieHostile,
    flux: 'clinique',
    emetteur: XSS_LABEL,
    recueLe: '2026-12-02T09:00:00Z',
    modalite: 'CR',
    degradee: true,
    pour: 'specialiste',
  },
]

const ALERTES: Omit<Alerte, 'qualification'>[] = [
  { id: '41', regle: 'DEGRADED_EMISSION', horodatage: '2026-12-03T08:00:00Z', gravite: 'moyenne', acteur: 'psd-clin-h1', correlationId: 'corr-j1' },
  { id: '39', regle: 'A1', horodatage: '2026-12-03T07:59:00Z', gravite: 'moyenne', acteur: 'psd-inconnu', occurrences: 7, derniereFois: '2026-12-03T08:03:00Z', correlationId: 'corr-j2' },
]

const JOURNAL: EvenementAudit[] = [
  { id: '42', horodatage: '2026-12-03T08:05:00Z', type: 'CHAIN_VERIFIED', acteur: 'system', ressource: 'chain:41.0', resultat: 'succes', correlationId: 'corr-j3' },
  { id: '41', horodatage: '2026-12-03T08:00:00Z', type: 'ALERT_RAISED', acteur: 'system', ressource: 'DEGRADED_EMISSION', resultat: 'succes', correlationId: 'corr-j1' },
  { id: '40', horodatage: '2026-12-03T08:00:00Z', type: 'COPY_ISSUED_DEGRADED', acteur: 'psd-clin-h1', ressource: IDS.imgNonMarquable, resultat: 'succes', correlationId: 'corr-j1' },
  { id: '39', horodatage: '2026-12-03T07:59:00Z', type: 'ALERT_RAISED', acteur: 'system', ressource: 'A1', resultat: 'succes', correlationId: 'corr-j2' },
  { id: '38', horodatage: '2026-12-03T07:59:00Z', type: 'AUTH_FAILURE', acteur: 'psd-inconnu', ressource: '-', resultat: 'refus', correlationId: 'corr-j2' },
]

/** Page par numéro d'entrée ; curseur ou taille mal formé : 400, avant toute lecture. */
function journalPage<T extends { id: string }>(rows: T[], q: URLSearchParams): Response {
  const cursor = q.get('curseur')
  const size = q.get('taille') ?? '50'
  if ((cursor !== null && !/^[1-9][0-9]{0,15}$/.test(cursor)) || !/^([1-9][0-9]?|100)$/.test(size)) return problem(400)
  const left = rows.filter((r) => cursor === null || Number(r.id) < Number(cursor))
  const elements = left.slice(0, Number(size))
  const last = elements[elements.length - 1]
  return ok(left.length > elements.length && last ? { elements, suivant: last.id } : { elements })
}

// ------------------------------------------------------------------------------------- authentification

export interface ApiMockOptions {
  now?: () => number
  /** Jeton encore valide côté iam (révocation) ; par défaut : tout jeton bien formé et non expiré. */
  isLive?: (bearer: string) => boolean
}

type Guard = { claims: Claims } | { response: Response }

function guard(request: Request, roles: readonly Role[], opts: ApiMockOptions, reauth = false): Guard {
  const now = opts.now?.() ?? Date.now()
  const m = /^Bearer ([A-Za-z0-9._-]{1,4096})$/.exec(request.headers.get('Authorization') ?? '')
  if (!m?.[1]) return { response: problem(401) }
  let claims: Claims
  try {
    claims = readClaims(m[1])
  } catch {
    return { response: problem(401) }
  }
  if (claims.exp <= now || (opts.isLive && !opts.isLive(m[1]))) return { response: problem(401) }
  if (!claims.roles.some((r) => roles.includes(r))) return { response: notFound() }
  if (reauth && (claims.authTime === undefined || now - claims.authTime > REAUTH_MAX_AGE_MS)) {
    return {
      response: problem(401, 'urn:medimage:problem:reauthentication-required', {
        'WWW-Authenticate': 'Bearer error="insufficient_user_authentication", max_age=300',
      }),
    }
  }
  return { claims }
}

const CLIN: Role[] = ['clinicien']
const IMPORTEURS: Role[] = ['clinicien', 'specialiste']
const RECEVEURS: Role[] = ['specialiste', 'chercheur']
const VERIFICATEURS: Role[] = ['specialiste', 'responsable_securite']
const RS: Role[] = ['responsable_securite']
const ADMIN: Role[] = ['administrateur']

// --------------------------------------------------------------------------------------------- fichiers

async function readDicom(request: Request): Promise<{ sha: string; name: string } | Response> {
  const header = request.headers.get('Repr-Digest') ?? ''
  const m = /^sha-256=:([A-Za-z0-9+/]{43}=):$/.exec(header)
  if (!m) return problem(400)
  if (request.headers.get('Content-Type') !== 'application/dicom') return problem(415)
  const buf = await request.arrayBuffer()
  if (buf.byteLength > 83_886_080) return problem(413)
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', buf))
  let bin = ''
  for (const b of digest) bin += String.fromCharCode(b)
  if (btoa(bin) !== m[1]) return problem(422) // SEC-F03 : écart de SHA-256
  const sha = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('')
  // Le nom du fichier n'est pas transmis par la PWA : les scénarios lisent un marqueur ASCII en tête du contenu.
  const name = new TextDecoder().decode(new Uint8Array(buf, 0, Math.min(buf.byteLength, 64)))
  return { sha, name }
}

/** Une image seule : référence de dossier pour le clinicien seulement ; validation réservée à une autre personne. */
function detail(img: Image, claims: Claims): Image {
  return {
    ...img,
    ...(claims.roles.includes('clinicien') ? { referenceDossier: `d0551e00${img.id.slice(8)}` } : {}),
    ...(autrePersonne(img, claims) ? { validationAutrePersonne: true as const } : {}),
  }
}

function autrePersonne(img: Image, claims: Claims): boolean {
  return img.etat === 'roni_proposee' && db.deuxiemePersonne.get(img.id) === claims.sub
}

/** Page de 50 lignes au plus ; curseur de 32 caractères, comme le serveur : ici, l'identifiant de la dernière ligne lue. */
function page<T extends { id: string }>(request: Request, key: 'images' | 'copies', rows: T[]) {
  const q = new URL(request.url).searchParams
  const taille = q.get('taille') ?? '50'
  if (!/^[1-9]\d{0,2}$/.test(taille) || Number(taille) > 100) return problem(400)
  const curseur = q.get('curseur')
  let debut = 0
  if (curseur !== null) {
    debut = rows.findIndex((r) => r.id.replaceAll('-', '') === curseur) + 1
    if (debut === 0) return problem(400)
  }
  const lues = rows.slice(debut, debut + Number(taille))
  const reste = debut + lues.length < rows.length
  return ok({ [key]: lues, ...(reste ? { suivant: lues[lues.length - 1]!.id.replaceAll('-', '') } : {}) })
}

function flip(hex: string): string {
  return (hex[0] === '0' ? '1' : '0') + hex.slice(1)
}

// --------------------------------------------------------------------------------------------- handlers

export function createApiHandlers(apiOrigin: string, opts: ApiMockOptions = {}) {
  const u = (p: string) => `${apiOrigin}/api${p}`
  return [
    http.get(u('/health'), () => ok({ status: 'UP' })),

    http.get(u('/images'), ({ request }) => {
      const g = guard(request, IMPORTEURS, opts)
      return 'response' in g ? g.response : page(request, 'images', db.images)
    }),

    http.post(u('/images'), async ({ request }) => {
      const g = guard(request, IMPORTEURS, opts)
      if ('response' in g) return g.response
      const f = await readDicom(request)
      if (f instanceof Response) return f
      if (f.name.includes('sature')) return problem(429, 'about:blank', { 'Retry-After': '7' })
      if (f.name.includes('erreur')) return problem(500)
      if (f.name.includes('non-configure')) return problem(503, 'urn:medimage:problem:service-not-configured')
      const nonMarquable = f.name.includes('non-marquable')
      const img: Image = {
        id: uuid(),
        etat: 'analyse_en_cours',
        modalite: 'CT',
        lignes: nonMarquable ? 256 : 512,
        colonnes: nonMarquable ? 256 : 512,
        importeeLe: new Date().toISOString(),
        sha256: f.name.includes('altere') ? flip(f.sha) : f.sha,
        roni: nonMarquable ? undefined : { blocs: 1210, blocsRequis: 290, versionProfil: '4' },
      }
      db.images.unshift(img)
      db.analyseRestante.set(img.id, 1)
      if (f.name.includes('deuxieme-personne')) db.deuxiemePersonne.set(img.id, g.claims.sub)
      if (nonMarquable) {
        db.analyseRestante.delete(img.id)
        img.etat = 'non_marquable'
        img.motifNonMarquable = 'capacite_insuffisante'
      }
      return ok(detail(img, g.claims), 201, { Location: `/api/images/${img.id}` })
    }),

    http.get(u('/images/:id'), ({ request, params }) => {
      const g = guard(request, IMPORTEURS, opts)
      if ('response' in g) return g.response
      const img = db.images.find((i) => i.id === params.id)
      if (!img) return notFound()
      const left = db.analyseRestante.get(img.id)
      if (left !== undefined) {
        if (left <= 0) {
          db.analyseRestante.delete(img.id)
          img.etat = 'roni_proposee'
        } else db.analyseRestante.set(img.id, left - 1)
      }
      return ok(detail(img, g.claims))
    }),

    http.get(u('/images/:id/apercu'), ({ request, params }) => {
      const g = guard(request, IMPORTEURS, opts)
      if ('response' in g) return g.response
      const img = db.images.find((i) => i.id === params.id)
      if (!img) return notFound()
      return img.motifNonMarquable === 'annotation_incrustee' ? problem(409) : png(PREVIEW_PNG_BASE64)
    }),

    http.get(u('/images/:id/roni-masque'), ({ request, params }) => {
      const g = guard(request, IMPORTEURS, opts)
      if ('response' in g) return g.response
      return db.images.some((i) => i.id === params.id && i.roni) ? png(RONI_MASK_PNG_BASE64) : notFound()
    }),

    http.post(u('/images/:id/decision-roni'), async ({ request, params }) => {
      const g = guard(request, IMPORTEURS, opts)
      if ('response' in g) return g.response
      const img = db.images.find((i) => i.id === params.id)
      if (!img) return notFound()
      const body = (await request.json()) as Record<string, unknown>
      const champs = Object.keys(body).sort().join()
      const valide = body.decision === 'valider' && body.aucunTexteIncruste === true && champs === 'aucunTexteIncruste,decision'
      const refus =
        body.decision === 'refuser' && MOTIFS_REFUS_RONI.some((m) => m === body.motif) && champs === 'decision,motif'
      if (!valide && !refus) return problem(400)
      if (img.etat !== 'roni_proposee') return problem(409)
      if (valide && autrePersonne(img, g.claims)) return problem(409, 'urn:medimage:problem:second-person-required')
      img.etat = valide ? 'marquable' : 'non_marquable'
      if (refus) img.motifNonMarquable = 'roni_refusee'
      return ok(detail(img, g.claims))
    }),

    http.get(u('/destinataires'), ({ request }) => {
      const g = guard(request, CLIN, opts)
      if ('response' in g) return g.response
      const flux = new URL(request.url).searchParams.get('flux')
      return ok(DESTINATAIRES.filter((d) => d.flux === flux))
    }),

    http.get(u('/protocoles'), ({ request }) => {
      const g = guard(request, CLIN, opts)
      return 'response' in g ? g.response : ok(PROTOCOLES)
    }),

    http.post(u('/emissions'), async ({ request }) => {
      const g = guard(request, CLIN, opts, true)
      if ('response' in g) return g.response
      const b = (await request.json()) as { imageId?: string; destinataireId?: string; modeDegradeAccepte?: boolean; motifNonMarquee?: string; attestationAucunTexteVisible?: boolean }
      const img = db.images.find((i) => i.id === b.imageId)
      const dest = DESTINATAIRES.find((d) => d.id === b.destinataireId && d.flux === 'clinique')
      if (!img || !dest) return notFound()
      if (img.etat === 'roni_proposee' || img.etat === 'analyse_en_cours') return problem(409)
      const degraded = img.etat === 'non_marquable'
      if (degraded && b.modeDegradeAccepte !== true) return problem(409)
      const regle = regleCopie(img.motifNonMarquable)
      if (degraded && regle === 'interdite') return problem(409, 'urn:medimage:problem:unmarked-copy-forbidden')
      if (degraded && regle === 'permise' && b.attestationAucunTexteVisible !== true) {
        return problem(409, 'urn:medimage:problem:attestation-required')
      }
      if (degraded && regle === 'reglage') {
        if (db.parametres.find((p) => p.cle === 'texte_incruste')?.valeur !== 'oui') {
          return problem(409, 'urn:medimage:problem:burned-in-forbidden')
        }
        if (!b.motifNonMarquee) return problem(409, 'urn:medimage:problem:unmarked-reason-required')
      }
      const e = {
        id: uuid(),
        imageId: img.id,
        destinataireId: dest.id,
        flux: 'clinique' as const,
        etat: 'en_cours' as const,
        creeeLe: new Date().toISOString(),
        cible: degraded ? ('emise_degradee' as const) : ('emise' as const),
      }
      db.emissions.set(e.id, e)
      const { cible: _c, ...pub } = e
      return ok(pub, 202, { Location: `/api/emissions/${e.id}` })
    }),

    http.post(u('/exports-recherche'), async ({ request }) => {
      const g = guard(request, CLIN, opts, true)
      if ('response' in g) return g.response
      const b = (await request.json()) as Record<string, unknown>
      const img = db.images.find((i) => i.id === b.imageId)
      const labo = DESTINATAIRES.find((d) => d.id === b.laboratoireId && d.flux === 'recherche')
      const proto = PROTOCOLES.find((p) => p.id === b.protocoleId && p.laboratoireId === b.laboratoireId)
      if (!img || !labo || !proto) return notFound()
      if (b.attestationAucunIdentifiantIncruste !== true) return problem(422) // RM08, SEC-M05
      if (img.etat !== 'marquable') return problem(409) // RM05 : refus en recherche
      const e = {
        id: uuid(),
        imageId: img.id,
        destinataireId: labo.id,
        flux: 'recherche' as const,
        etat: 'en_cours' as const,
        creeeLe: new Date().toISOString(),
        cible: 'emise' as const,
      }
      db.emissions.set(e.id, e)
      const { cible: _c, ...pub } = e
      return ok(pub, 202, { Location: `/api/emissions/${e.id}` })
    }),

    http.get(u('/emissions/:id'), ({ request, params }) => {
      const g = guard(request, CLIN, opts)
      if ('response' in g) return g.response
      const e = db.emissions.get(String(params.id))
      if (!e) return notFound()
      if (e.etat === 'en_cours') e.etat = e.cible
      const { cible: _c, ...pub } = e
      return ok(pub)
    }),

    http.get(u('/reception'), ({ request }) => {
      const g = guard(request, RECEVEURS, opts)
      if ('response' in g) return g.response
      const claims = g.claims
      const recues = RECUES.filter((c) => claims.roles.includes(c.pour)).map(({ pour: _p, ...c }) => c)
      return page(request, 'copies', recues)
    }),

    http.get(u('/reception/:id'), ({ request, params }) => {
      const g = guard(request, RECEVEURS, opts)
      if ('response' in g) return g.response
      const claims = g.claims
      const c = RECUES.find((x) => x.id === params.id && claims.roles.includes(x.pour))
      if (!c) return notFound() // autre destinataire : 404 identique (SEC03)
      const { pour: _p, ...pub } = c
      return ok(pub)
    }),

    http.get(u('/reception/:id/apercu'), ({ request, params }) => {
      const g = guard(request, RECEVEURS, opts)
      if ('response' in g) return g.response
      const claims = g.claims
      return RECUES.some((x) => x.id === params.id && claims.roles.includes(x.pour)) ? png(PREVIEW_PNG_BASE64) : notFound()
    }),

    http.get(u('/reception/:id/copie'), ({ request, params }) => {
      const g = guard(request, RECEVEURS, opts)
      if ('response' in g) return g.response
      const claims = g.claims
      if (!RECUES.some((x) => x.id === params.id && claims.roles.includes(x.pour))) return notFound()
      const bytes = new Uint8Array(256)
      bytes.set(new TextEncoder().encode('DICM'), 128) // préambule vide + « DICM » : copie synthétique
      return new HttpResponse(bytes, {
        status: 200,
        headers: {
          ...NO_STORE,
          'Content-Type': 'application/dicom',
          'Content-Disposition': `attachment; filename="copie-${String(params.id)}.dcm"`,
        },
      })
    }),

    http.post(u('/verifications'), async ({ request }) => {
      const g = guard(request, VERIFICATEURS, opts)
      if ('response' in g) return g.response
      const f = await readDicom(request)
      if (f instanceof Response) return f
      const v: Verification = { id: uuid(), etat: 'en_cours', sha256: f.sha }
      const final: Verification = f.name.includes('falsifie')
        ? { ...v, etat: 'termine', verdict: 'non_conforme', motif: 'signature_invalide' }
        : f.name.includes('revoquee')
          ? { ...v, etat: 'termine', verdict: 'non_conforme', motif: 'cle_revoquee' }
          : { ...v, etat: 'termine', verdict: 'conforme', motif: 'preuve_valide' }
      db.verifications.set(v.id, final)
      return ok(v, 202, { Location: `/api/verifications/${v.id}` })
    }),

    http.get(u('/verifications/:id'), ({ request, params }) => {
      const g = guard(request, VERIFICATEURS, opts)
      if ('response' in g) return g.response
      const v = db.verifications.get(String(params.id))
      return v ? ok(v) : notFound()
    }),

    http.post(u('/extractions-lien'), async ({ request }) => {
      const g = guard(request, CLIN, opts, true)
      if ('response' in g) return g.response
      const f = await readDicom(request)
      if (f instanceof Response) return f
      if (f.name.includes('sans-jeton')) return notFound()
      return ok({ reference: 'DOSSIER-SYN-0042', sha256: f.sha })
    }),

    http.post(u('/analyses'), async ({ request }) => {
      const g = guard(request, RS, opts, true)
      if ('response' in g) return g.response
      const imageId = new URL(request.url).searchParams.get('imageId')
      if (!imageId) return problem(400)
      if (!db.images.some((i) => i.id === imageId)) return notFound()
      const f = await readDicom(request)
      if (f instanceof Response) return f
      const a: Analyse = { id: uuid(), etat: 'en_cours', sha256: f.sha }
      const final: Analyse = f.name.includes('fuite')
        ? {
            ...a,
            etat: 'termine',
            resultat: 'attribue',
            seuil: 12.5,
            accuses: [{ destinataireId: IDS.destSpec, libelle: 'Spécialiste B (synthétique)', score: 31.2, confiance: 'elevee' }],
          }
        : f.name.includes('recadree')
          ? { ...a, etat: 'termine', resultat: 'incertain', seuil: 12.5, accuses: [] }
          : { ...a, etat: 'termine', resultat: 'impossible', accuses: [] }
      db.analyses.set(a.id, final)
      return ok(a, 202, { Location: `/api/analyses/${a.id}` })
    }),

    http.get(u('/analyses/:id'), ({ request, params }) => {
      const g = guard(request, RS, opts)
      if ('response' in g) return g.response
      const a = db.analyses.get(String(params.id))
      return a ? ok(a) : notFound()
    }),

    http.get(u('/alertes'), ({ request }) => {
      const g = guard(request, RS, opts)
      if ('response' in g) return g.response
      const q = new URL(request.url).searchParams
      const regle = q.get('regle')
      const statut = q.get('statut')
      if (statut !== null && !['aucun', ...STATUTS].includes(statut)) return problem(400)
      const alertes: Alerte[] = ALERTES.map((a) => ({ ...a, qualification: db.qualifications.get(a.id) ?? null }))
      return journalPage(
        alertes.filter((a) => (!regle || a.regle === regle) && (statut === null || (a.qualification?.statut ?? 'aucun') === statut)),
        q,
      )
    }),

    http.post(u('/alertes/:id/qualification'), async ({ request, params }) => {
      const g = guard(request, RS, opts)
      if ('response' in g) return g.response
      const b = (await request.json().catch(() => null)) as Record<string, unknown> | null
      const statut = STATUTS.find((s) => s === b?.statut)
      const commentaire = b?.commentaire ?? ''
      if (!b || !statut || typeof commentaire !== 'string' || [...commentaire].length > COMMENTAIRE_MAX) return problem(400)
      if (Object.keys(b).some((k) => k !== 'statut' && k !== 'commentaire')) return problem(400)
      const alerte = ALERTES.find((a) => a.id === params.id)
      if (!alerte) return notFound()
      const qualification: Qualification = {
        statut,
        commentaire: commentaire.trim() === '' ? null : commentaire,
        auteur: g.claims.sub,
        horodatage: new Date(opts.now?.() ?? Date.now()).toISOString(),
      }
      db.qualifications.set(alerte.id, qualification)
      return ok(qualification, 201)
    }),

    http.get(u('/journal'), ({ request }) => {
      const g = guard(request, RS, opts)
      if ('response' in g) return g.response
      const q = new URL(request.url).searchParams
      const type = q.get('type')
      const corr = q.get('correlation')
      return journalPage(JOURNAL.filter((e) => (!type || e.type === type) && (!corr || e.correlationId === corr)), q)
    }),

    http.post(u('/journal/verification'), ({ request }) => {
      const g = guard(request, RS, opts)
      return 'response' in g ? g.response : ok({ valide: true, verifieeLe: new Date().toISOString(), entrees: 42, ancrages: 3, anomalies: [] })
    }),

    http.get(u('/admin/parametres'), ({ request }) => {
      const g = guard(request, ADMIN, opts)
      return 'response' in g ? g.response : ok(db.parametres)
    }),

    http.put(u('/admin/parametres/:cle'), async ({ request, params }) => {
      const g = guard(request, ADMIN, opts, true)
      if ('response' in g) return g.response
      const b = (await request.json()) as { valeur?: string }
      const p = db.parametres.find((x) => x.cle === params.cle)
      if (!p) return notFound()
      const v = b.valeur ?? ''
      const accepte = p.minimum === undefined ? v === 'oui' || v === 'non'
        : /^[1-9][0-9]{0,6}$/.test(v) && Number(v) >= p.minimum && Number(v) <= (p.maximum ?? 0)
      if (!accepte) return problem(400)
      p.valeur = v
      return ok(p)
    }),

    http.get(u('/cles'), ({ request }) => {
      const g = guard(request, RS, opts)
      return 'response' in g ? g.response : ok(db.cles)
    }),

    http.post(u('/cles'), ({ request }) => {
      const g = guard(request, RS, opts, true)
      if ('response' in g) return g.response
      return db.cles.some((k) => k.statut === 'active') ? problem(409) : ok({ kid: newMockKey() }, 201)
    }),

    http.post(u('/cles/:kid/renouvellement'), ({ request, params }) => {
      const g = guard(request, RS, opts, true)
      if ('response' in g) return g.response
      const old = db.cles.filter((k) => String(k.kid) === params.kid)
      if (old.length === 0) return notFound()
      if (old.some((k) => k.statut !== 'active')) return problem(409)
      const now = new Date().toISOString()
      for (const k of old) Object.assign(k, { statut: 'remplacee', valideAu: now })
      return ok({ kid: newMockKey() }, 201)
    }),

    http.post(u('/cles/:kid/revocation'), async ({ request, params }) => {
      const g = guard(request, RS, opts, true)
      if ('response' in g) return g.response
      const b = (await request.json()) as Record<string, unknown>
      if (Object.keys(b).join() !== 'motif' || !MOTIFS_REVOCATION.includes(b.motif as MotifRevocation)) return problem(400)
      const known = db.cles.filter((k) => String(k.kid) === params.kid)
      if (known.length === 0) return notFound()
      if (known.some((k) => k.statut === 'revoquee')) return problem(409)
      const now = new Date().toISOString()
      for (const k of known) Object.assign(k, { statut: 'revoquee', valideAu: k.valideAu ?? now, revoqueeLe: now, motif: b.motif })
      return ok({ kid: Number(params.kid) })
    }),
  ]
}
