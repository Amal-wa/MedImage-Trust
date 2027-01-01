import { sha256 } from '@noble/hashes/sha2.js'
import type { Role } from '../api/types.ts'

/**
 * Simulateur d'iam pour les mocks (développement, Vitest, Playwright). Reprend le comportement de
 * middleware/iam (OAuthResource, ReauthResource) :
 *  - le mot de passe est reçu tel que saisi (NFKC comparé, comme iam avant Argon2id) ;
 *  - /oauth/authorize : client_id ou redirect_uri invalides → erreur JSON, sans redirection ; tout autre refus →
 *    303 vers la redirect_uri avec error, state (s'il est bien formé) et iss (RFC 6749 §4.1.2.1, RFC 9207) ;
 *    identifiants, TOTP ou tenant refusés : même error=access_denied ; ralentissement : temporarily_unavailable ;
 *  - /admin/comptes et /activation : comme AccountResource et ActivationResource. Le secret TOTP est factice : le code de
 *    démonstration DEMO_TOTP vaut pour tous les comptes.
 * Comptes et données synthétiques (SEC-P02), présents seulement dans les builds mock et test.
 */
export const DEMO_PASSWORD = 'Synthetique-2026!'
export const DEMO_TOTP = '123456'
/** Code de secours de démonstration, au format d'iam (10 caractères de l'alphabet sans I, L, O, 0, 1). */
export const DEMO_RECOVERY = 'ABCDE-FGHJK'
/** Suffixe de test : authentification datée de 10 min (ré-authentification, SEC02). Permis par la règle d'iam. */
export const STALE_SUFFIX = '.ancien'
export const CLIENT_ID = 'medimage-pwa'
export const REFRESH_COOKIE = 'mit-refresh-mock'
export const MOCK_ISSUER = 'https://iam.medimage.localhost'
/** Forme du state acceptée par iam (OAuthService). */
const STATE = /^[A-Za-z0-9._~-]{16,128}$/

export const TENANTS = {
  H1: 'a1111111-1111-4111-8111-11111111111a',
  H2: 'b2222222-2222-4222-8222-22222222222b',
  L1: 'c3333333-3333-4333-8333-33333333333c',
} as const

export interface MockUser {
  sub: string
  roles: Role[]
  tenant: string
  etab: string
  /** TOTP non confirmé au départ (compte en attente). */
  pending?: boolean
}

export const MOCK_USERS: Record<string, MockUser> = {
  clinicien: { sub: 'psd-clin-h1', roles: ['clinicien'], tenant: TENANTS.H1, etab: 'H1' },
  specialiste: { sub: 'psd-spec-h2', roles: ['specialiste'], tenant: TENANTS.H2, etab: 'H2' },
  chercheur: { sub: 'psd-cher-l1', roles: ['chercheur'], tenant: TENANTS.L1, etab: 'L1' },
  securite: { sub: 'psd-rs-h1', roles: ['responsable_securite'], tenant: TENANTS.H1, etab: 'H1' },
  admin: { sub: 'psd-adm-h1', roles: ['administrateur'], tenant: TENANTS.H1, etab: 'H1' },
  /** Compte en attente : son TOTP n'est pas encore confirmé (première connexion par un code TOTP juste). */
  nouveau: { sub: 'psd-new-h1', roles: ['clinicien'], tenant: TENANTS.H1, etab: 'H1', pending: true },
}

/** redirect_uri enregistrées par défaut : serveurs des mocks et jsdom (Vitest). */
export const DEFAULT_REDIRECT_URIS: readonly string[] = [
  'http://localhost:4174/connexion/retour',
  'http://localhost:5174/connexion/retour',
  'http://localhost:3000/connexion/retour',
]

/** Formats d'iam (contrat : frontend/contract/iam-authorize.json, vérifié des deux côtés). */
const LOGIN = /^[a-z0-9][a-z0-9._-]{2,63}$/
const UNITE = /^[A-Za-z0-9._:-]{1,32}$/
const TENANT_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const TOTP = /^[0-9]{6}$/

/** Forme canonique d'un code de secours, comme RecoveryCodes.canonical d'iam ; null sinon. */
export function canonicalRecovery(input: string | null): string | null {
  if (input === null || input.length > 32) return null
  const s = input.replace(/[ -]/g, '').toUpperCase()
  return /^[A-HJKMNP-Z2-9]{10}$/.test(s) ? s : null
}

/** Compte tenu par le simulateur : ceux de MOCK_USERS, puis ceux que l'administrateur crée. */
interface MockAccount extends MockUser {
  id: string
  login: string
  /** Forme NFKC ; null : compte à activer. */
  password: string | null
  secondFactor: boolean
  disabled: boolean
  /** Une session ouverte avant cet instant est fermée. */
  sessionsFrom: number
  code?: { value: string; exp: number; started: boolean }
}

const ADMIN_ROLES: readonly Role[] = ['clinicien', 'specialiste', 'chercheur', 'responsable_securite', 'administrateur']
const ACTIVATION_TTL_MS = 24 * 60 * 60 * 1000
const REAUTH_MAX_AGE_MS = 5 * 60 * 1000
const CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'
/** Secret factice montré à l'activation (base32, RFC 4648). */
export const DEMO_TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'

function draw(length: number): string {
  let out = ''
  while (out.length < length) {
    const b = crypto.getRandomValues(new Uint8Array(1))[0]!
    if (b < 248) out += CODE_ALPHABET[b % CODE_ALPHABET.length]
  }
  return out
}

/** Forme canonique d'un code d'activation, comme ActivationCode.canonical d'iam ; null sinon. */
function canonicalActivation(input: unknown): string | null {
  if (typeof input !== 'string' || input.length > 32) return null
  const s = input.replace(/[ -]/g, '').toUpperCase()
  return /^[A-HJKMNP-Z2-9]{16}$/.test(s) ? s : null
}

function parseObject(body: string): Record<string, unknown> | null {
  try {
    const o: unknown = JSON.parse(body)
    return o && typeof o === 'object' && !Array.isArray(o) ? (o as Record<string, unknown>) : null
  } catch {
    return null
  }
}

function problem(status: number, type = 'about:blank', headers: Record<string, string> = {}): IamResponse {
  const correlationId = crypto.randomUUID()
  return {
    status,
    body: JSON.stringify({ type, title: 'Problem', status, correlationId }),
    headers: {
      'Content-Type': 'application/problem+json',
      'Cache-Control': 'no-store',
      'X-Correlation-ID': correlationId,
      ...headers,
    },
  }
}

const ACCESS_TTL_MS = 5 * 60 * 1000
const CODE_TTL_MS = 60 * 1000
const REFRESH_TTL_MS = 8 * 60 * 60 * 1000
const STALE_AUTH_MS = 10 * 60 * 1000

export interface IamResponse {
  status: number
  body?: string
  location?: string
  setCookie?: string[]
  headers?: Record<string, string>
}

function b64url(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function random(n = 24): string {
  return b64url(crypto.getRandomValues(new Uint8Array(n)))
}

function iso(t: number): string {
  return new Date(t).toISOString().replace(/\.\d{3}Z$/, 'Z')
}

const enc = new TextEncoder()

/** Jeton au format PASETO v4.public : message JSON ‖ 64 octets (signature factice, jamais vérifiée par la PWA). */
export function mockAccessToken(user: MockUser, authTime: number, now: number, jti: string = random(16)): string {
  const claims = {
    iss: MOCK_ISSUER,
    sub: user.sub,
    tid: user.tenant,
    aud: ['api'],
    iat: iso(now),
    exp: iso(now + ACCESS_TTL_MS),
    jti,
    roles: user.roles,
    auth_time: iso(authTime),
    amr: ['pwd', 'otp'],
    etab: user.etab,
  }
  const msg = enc.encode(JSON.stringify(claims))
  const payload = new Uint8Array(msg.length + 64)
  payload.set(msg)
  return `v4.public.${b64url(payload)}.${b64url(enc.encode('{"kid":"k4.pid.mock"}'))}`
}

function json(status: number, body: unknown, extra: Partial<IamResponse> = {}): IamResponse {
  return {
    status,
    body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
    ...extra,
  }
}

function oauthError(status: number, code: string): IamResponse {
  return json(status, { error: code })
}

function refreshCookie(value: string, maxAgeS: number): string {
  return `${REFRESH_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeS}`
}

interface CodeEntry {
  user: MockAccount
  challenge: string
  redirectUri: string
  exp: number
  authTime: number
}

interface RefreshEntry {
  user: MockAccount
  authTime: number
  exp: number
}

export class MockIam {
  private readonly codes = new Map<string, CodeEntry>()
  private readonly refreshes = new Map<string, RefreshEntry>()
  private readonly sessions = new Map<string, { user: MockAccount; authTime: number }>()
  /** Comptes par « tenant/identifiant ». */
  private readonly accounts = new Map<string, MockAccount>()
  /** Comptes en attente dont le TOTP a été confirmé par une première connexion. */
  private readonly confirmed = new Set<string>()
  private readonly expectedPassword = DEMO_PASSWORD.normalize('NFKC')
  /** Nombre de tentatives refusées, pour simuler le ralentissement (429 au-delà de 5). */
  private failures = 0

  /**
   * @param redirectUris redirect_uri enregistrées (égalité exacte, comme iam) : par défaut, celles des serveurs des
   *                     mocks (vite preview 4174, vite dev 5174) et de jsdom (Vitest, http://localhost:3000)
   * @param issuer       iss des redirections (RFC 9207) ; par défaut l'origine de la PWA, qui sert aussi l'iam simulé
   */
  constructor(
    private readonly now: () => number = Date.now,
    private readonly redirectUris: readonly string[] = DEFAULT_REDIRECT_URIS,
    private readonly issuer?: string,
  ) {
    for (const [login, u] of Object.entries(MOCK_USERS)) {
      const id = crypto.randomUUID()
      this.accounts.set(`${u.tenant}/${login}`, {
        ...u,
        roles: [...u.roles],
        id,
        sub: id,
        login,
        password: this.expectedPassword,
        secondFactor: true,
        disabled: false,
        sessionsFrom: 0,
      })
    }
  }

  private static usable(a: MockAccount, authTime: number): boolean {
    return !a.disabled && a.password !== null && a.secondFactor && authTime >= a.sessionsFrom
  }

  authorize(form: URLSearchParams): IamResponse {
    const p = (k: string) => form.get(k) ?? ''
    const redirectUri = p('redirect_uri')
    // Client ou redirect_uri non enregistrés : jamais de redirection, erreur affichée par iam.
    if (p('client_id') !== CLIENT_ID || !this.redirectUris.includes(redirectUri)) {
      return oauthError(400, 'invalid_request')
    }
    const stateOk = STATE.test(p('state'))
    const back = (params: Record<string, string>) => {
      const u = new URL(redirectUri)
      for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v)
      if (stateOk) u.searchParams.set('state', p('state'))
      u.searchParams.set('iss', this.issuer ?? u.origin)
      return {
        status: 303,
        location: u.toString(),
        headers: { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' },
      }
    }
    if (
      p('response_type') !== 'code' ||
      p('code_challenge_method') !== 'S256' ||
      !/^[A-Za-z0-9_-]{43}$/.test(p('code_challenge')) ||
      !stateOk
    ) {
      return back({ error: 'invalid_request' })
    }
    if (this.failures >= 5) return back({ error: 'temporarily_unavailable' })
    // Comme iam : identifiant et tenant au format exact, sinon compte introuvable.
    const login = LOGIN.test(p('username')) ? p('username') : ''
    const stale = login.endsWith(STALE_SUFFIX)
    const name = stale ? login.slice(0, -STALE_SUFFIX.length) : login
    const user = TENANT_UUID.test(p('tenant')) ? this.accounts.get(`${p('tenant')}/${name}`) : undefined
    const passwordOk =
      !!user && MockIam.usable(user, Infinity) && p('password').normalize('NFKC') === user.password
    const confirmed = !!user && !(user.pending && !this.confirmed.has(user.id))
    // Comme iam : TOTP s'il est présent (même vide), sinon code de secours, accepté seulement après la première
    // connexion (TOTP confirmé).
    const secondOk = form.has('totp')
      ? TOTP.test(p('totp')) && p('totp') === DEMO_TOTP
      : confirmed && canonicalRecovery(form.get('recovery_code')) === canonicalRecovery(DEMO_RECOVERY)
    if (!user || !passwordOk || !secondOk) {
      this.failures++
      return back({ error: 'access_denied' })
    }
    if (form.has('totp')) this.confirmed.add(user.id)
    this.failures = 0
    const code = random(24)
    const authTime = stale ? this.now() - STALE_AUTH_MS : this.now()
    this.codes.set(code, { user, challenge: p('code_challenge'), redirectUri, exp: this.now() + CODE_TTL_MS, authTime })
    return back({ code })
  }

  /** Session d'un jeton d'accès ; comme iam et api, fermée dès que le compte est désactivé ou réinitialisé. */
  private live(bearer: string | null) {
    const s = bearer ? this.sessions.get(bearer) : undefined
    return s && MockIam.usable(s.user, s.authTime) ? s : undefined
  }

  token(form: URLSearchParams, cookies: Record<string, string>): IamResponse {
    const grant = form.get('grant_type')
    if (form.get('client_id') !== CLIENT_ID) return oauthError(401, 'invalid_client')
    if (grant === 'authorization_code') {
      const code = form.get('code') ?? ''
      const entry = this.codes.get(code)
      this.codes.delete(code) // usage unique
      if (!entry || entry.exp < this.now() || entry.redirectUri !== form.get('redirect_uri')) {
        return oauthError(400, 'invalid_grant')
      }
      const verifier = form.get('code_verifier') ?? ''
      if (b64url(sha256(enc.encode(verifier))) !== entry.challenge) return oauthError(400, 'invalid_grant')
      if (!MockIam.usable(entry.user, entry.authTime)) return oauthError(400, 'invalid_grant')
      return this.issue(entry.user, entry.authTime)
    }
    if (grant === 'refresh_token') {
      if (form.has('refresh_token')) return oauthError(400, 'invalid_request')
      const value = cookies[REFRESH_COOKIE] ?? ''
      const entry = this.refreshes.get(value)
      this.refreshes.delete(value) // rotation
      if (!entry || entry.exp < this.now() || !MockIam.usable(entry.user, entry.authTime)) {
        return oauthError(400, 'invalid_grant')
      }
      return this.issue(entry.user, entry.authTime)
    }
    return oauthError(400, grant ? 'unsupported_grant_type' : 'invalid_request')
  }

  reauth(bearer: string | null, form: URLSearchParams): IamResponse {
    const s = this.live(bearer)
    if (!s) return oauthError(401, 'access_denied')
    const secondOk = form.has('totp')
      ? form.get('totp') === DEMO_TOTP
      : canonicalRecovery(form.get('recovery_code')) === canonicalRecovery(DEMO_RECOVERY)
    if ((form.get('password') ?? '').normalize('NFKC') !== s.user.password || !secondOk) {
      return oauthError(400, 'invalid_grant')
    }
    this.sessions.delete(bearer ?? '')
    return this.issue(s.user, this.now())
  }

  revoke(bearer: string | null, cookies: Record<string, string>): IamResponse {
    if (bearer) this.sessions.delete(bearer)
    this.refreshes.delete(cookies[REFRESH_COOKIE] ?? '')
    return json(200, {}, { setCookie: [refreshCookie('', 0)] })
  }

  // ------------------------------------------------------------------------------------- comptes (administrateur)

  private view(a: MockAccount) {
    const etat = a.disabled ? 'desactive' : a.password !== null && a.secondFactor ? 'actif' : 'a_activer'
    return {
      id: a.id,
      identifiant: a.login,
      roles: a.roles,
      etab: a.etab,
      actif: !a.disabled,
      etat,
      ...(etat === 'a_activer' && a.code ? { codeExpireLe: new Date(a.code.exp).toISOString() } : {}),
    }
  }

  private issueCode(a: MockAccount, status: number): IamResponse {
    const value = draw(16)
    a.code = { value, exp: this.now() + ACTIVATION_TTL_MS, started: false }
    return json(status, {
      compte: this.view(a),
      codeActivation: value.replace(/(.{4})(?!$)/g, '$1-'),
      expireLe: new Date(a.code.exp).toISOString(),
    })
  }

  private static rolesOf(value: unknown): Role[] | null {
    if (!Array.isArray(value) || value.length === 0 || new Set(value).size !== value.length) return null
    if (!value.every((r) => ADMIN_ROLES.includes(r as Role))) return null
    return ADMIN_ROLES.filter((r) => value.includes(r))
  }

  /** /admin/comptes… ; `path` sans la requête. */
  admin(method: string, path: string, query: URLSearchParams, bearer: string | null, body: string): IamResponse {
    const s = this.live(bearer)
    if (!s) return problem(401, 'about:blank', { 'WWW-Authenticate': 'Bearer' })
    if (!s.user.roles.includes('administrateur')) return problem(404)
    if (method !== 'GET' && this.now() - s.authTime > REAUTH_MAX_AGE_MS) {
      return problem(401, 'urn:medimage:problem:reauthentication-required', {
        'WWW-Authenticate': 'Bearer error="insufficient_user_authentication", max_age=300',
      })
    }
    const own = [...this.accounts.values()].filter((a) => a.tenant === s.user.tenant)
    const m = /^\/admin\/comptes(?:\/([0-9a-f-]{36})(\/activation|\/second-facteur|\/mot-de-passe)?)?$/.exec(path)
    if (!m) return problem(404)
    const [, id, action] = m
    if (id === undefined) {
      if (method === 'GET') {
        const after = query.get('curseur') ?? ''
        const size = Number(query.get('taille') ?? 50)
        const rows = own.filter((a) => a.login > after).sort((a, b) => (a.login < b.login ? -1 : 1))
        const page = rows.slice(0, size)
        return json(200, {
          comptes: page.map((a) => this.view(a)),
          ...(rows.length > size ? { suivant: page.at(-1)?.login } : {}),
        })
      }
      const o = parseObject(body)
      const roles = MockIam.rolesOf(o?.roles)
      const login = o?.identifiant
      const etab = o?.etab === undefined ? s.user.etab : o.etab
      if (typeof login !== 'string' || !LOGIN.test(login) || !roles) return problem(400)
      if (typeof etab !== 'string' || !UNITE.test(etab)) return problem(400)
      if (roles.includes('administrateur') && roles.length > 1) {
        return problem(409, 'urn:medimage:problem:role-combination-forbidden')
      }
      const key = `${s.user.tenant}/${login}`
      if (this.accounts.has(key)) return problem(409, 'urn:medimage:problem:login-taken')
      const newId = crypto.randomUUID()
      const a: MockAccount = {
        id: newId, sub: newId, login, roles, tenant: s.user.tenant, etab,
        password: null, secondFactor: false, disabled: false, sessionsFrom: 0,
      }
      this.accounts.set(key, a)
      return this.issueCode(a, 201)
    }
    const a = own.find((x) => x.id === id)
    if (!a) return problem(404)
    if (a === s.user) return problem(409, 'urn:medimage:problem:own-account')
    if (action) {
      const activated = a.password !== null && a.secondFactor
      const forgotten = action === '/mot-de-passe'
      const allowed = forgotten ? a.password !== null : activated === (action === '/second-facteur')
      if (a.disabled || !allowed) return problem(409)
      if (forgotten) a.password = null
      if (action !== '/activation') {
        a.secondFactor = false
        a.sessionsFrom = this.now()
      }
      return this.issueCode(a, 200)
    }
    const o = parseObject(body)
    if (!o || Object.keys(o).length === 0) return problem(400)
    const roles = o.roles === undefined ? a.roles : MockIam.rolesOf(o.roles)
    if (!roles || (o.actif !== undefined && typeof o.actif !== 'boolean')) return problem(400)
    if (roles.includes('administrateur') && roles.length > 1) {
      return problem(409, 'urn:medimage:problem:role-combination-forbidden')
    }
    a.roles = roles
    if (o.actif === false && !a.disabled) a.sessionsFrom = this.now()
    if (typeof o.actif === 'boolean') a.disabled = !o.actif
    return json(200, this.view(a))
  }

  // ------------------------------------------------------------------------------------- activation (titulaire)

  /** /activation/debut et /activation/fin : un seul refus tant que le code n'est pas juste. */
  activation(step: 'debut' | 'fin', body: string): IamResponse {
    const o = parseObject(body)
    if (!o || typeof o.tenant !== 'string' || typeof o.identifiant !== 'string' || typeof o.code !== 'string') {
      return oauthError(400, 'invalid_request')
    }
    if (this.failures >= 5) {
      const r = oauthError(429, 'temporarily_unavailable')
      return { ...r, headers: { ...r.headers, 'Retry-After': '30' } }
    }
    const refused = () => {
      this.failures++
      return oauthError(400, 'access_denied')
    }
    const a = this.accounts.get(`${o.tenant}/${o.identifiant}`)
    const code = canonicalActivation(o.code)
    if (!a?.code || a.disabled || code === null || a.code.value !== code || a.code.exp <= this.now()) return refused()
    if (step === 'debut') {
      a.code.started = true
      const label = `MedImage-Trust:${encodeURIComponent(a.login)}`
      return json(200, {
        otpauthUri: `otpauth://totp/${label}?secret=${DEMO_TOTP_SECRET}&issuer=MedImage-Trust&algorithm=SHA1&digits=6&period=30`,
        motDePasse: a.password === null ? 'nouveau' : 'actuel',
      })
    }
    if (typeof o.motDePasse !== 'string' || typeof o.totp !== 'string') return oauthError(400, 'invalid_request')
    if (!a.code.started) return refused()
    const password = o.motDePasse.normalize('NFKC')
    if (a.password === null) {
      const length = [...password].length
      if (length < 12) return json(422, { error: 'mot_de_passe_refuse', motif: 'too_short' })
      if (length > 128) return json(422, { error: 'mot_de_passe_refuse', motif: 'too_long' })
      if (/medimage/i.test(password)) return json(422, { error: 'mot_de_passe_refuse', motif: 'context_word' })
    } else if (a.password !== password) {
      return refused()
    }
    if (o.totp !== DEMO_TOTP) return json(422, { error: 'totp_refuse' })
    a.password = password
    a.secondFactor = true
    delete a.code
    this.failures = 0
    const codes = Array.from({ length: 10 }, () => draw(10).replace(/(.{5})(?!$)/, '$1-'))
    return json(200, { codesSecours: codes })
  }

  /** Jeton connu et non révoqué (utilisé par les mocks d'API pour simuler un 401 après déconnexion). */
  isLive(bearer: string): boolean {
    return this.live(bearer) !== undefined
  }

  private issue(user: MockAccount, authTime: number): IamResponse {
    const now = this.now()
    const token = mockAccessToken(user, authTime, now)
    this.sessions.set(token, { user, authTime })
    const refresh = random(32)
    this.refreshes.set(refresh, { user, authTime, exp: now + REFRESH_TTL_MS })
    return json(
      200,
      { access_token: token, token_type: 'Bearer', expires_in: ACCESS_TTL_MS / 1000 },
      { setCookie: [refreshCookie(refresh, REFRESH_TTL_MS / 1000)] },
    )
  }
}

export function parseCookies(header: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const part of (header ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim()
  }
  return out
}

export function bearerOf(header: string | null | undefined): string | null {
  const m = /^Bearer ([A-Za-z0-9._-]{1,4096})$/.exec(header ?? '')
  return m ? (m[1] ?? null) : null
}
