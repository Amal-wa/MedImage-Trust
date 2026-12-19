import { sha256 } from '@noble/hashes/sha2.js'
import type { Role } from '../api/types.ts'

/**
 * Simulateur d'iam pour les mocks (développement, Vitest, Playwright). Reprend le comportement de
 * middleware/iam (OAuthResource, ReauthResource) :
 *  - le mot de passe est reçu tel que saisi (NFKC comparé, comme iam avant Argon2id) ;
 *  - /oauth/authorize : client_id ou redirect_uri invalides → erreur JSON, sans redirection ; tout autre refus →
 *    303 vers la redirect_uri avec error, state (s'il est bien formé) et iss (RFC 6749 §4.1.2.1, RFC 9207) ;
 *    identifiants, TOTP ou tenant refusés : même error=access_denied ; ralentissement : temporarily_unavailable.
 * Comptes et données synthétiques (SEC-P02), présents seulement dans les builds mock et test.
 */
export const DEMO_PASSWORD = 'Synthetique-2026!'
export const DEMO_TOTP = '123456'
export const DEMO_RECOVERY = 'SECOURS-0001'
export const CLIENT_ID = 'medimage-pwa'
export const REFRESH_COOKIE = 'mit-refresh-mock'
export const MOCK_ISSUER = 'https://iam.medimage.localhost'
/** Forme du state acceptée par iam (OAuthService). */
const STATE = /^[A-Za-z0-9._~-]{16,128}$/

export const TENANTS = {
  H1: '11111111-1111-4111-8111-111111111111',
  H2: '22222222-2222-4222-8222-222222222222',
  L1: '33333333-3333-4333-8333-333333333333',
} as const

export interface MockUser {
  sub: string
  roles: Role[]
  tenant: string
  etab: string
}

export const MOCK_USERS: Record<string, MockUser> = {
  clinicien: { sub: 'psd-clin-h1', roles: ['clinicien'], tenant: TENANTS.H1, etab: 'H1' },
  specialiste: { sub: 'psd-spec-h2', roles: ['specialiste'], tenant: TENANTS.H2, etab: 'H2' },
  chercheur: { sub: 'psd-cher-l1', roles: ['chercheur'], tenant: TENANTS.L1, etab: 'L1' },
  securite: { sub: 'psd-rs-h1', roles: ['responsable_securite'], tenant: TENANTS.H1, etab: 'H1' },
  admin: { sub: 'psd-adm-h1', roles: ['administrateur'], tenant: TENANTS.H1, etab: 'H1' },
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
  user: MockUser
  challenge: string
  redirectUri: string
  exp: number
  authTime: number
}

interface RefreshEntry {
  user: MockUser
  authTime: number
  exp: number
}

export class MockIam {
  private readonly codes = new Map<string, CodeEntry>()
  private readonly refreshes = new Map<string, RefreshEntry>()
  private readonly sessions = new Map<string, { user: MockUser; authTime: number }>()
  private readonly expectedPassword = DEMO_PASSWORD.normalize('NFKC')
  /** Nombre de tentatives refusées, pour simuler le ralentissement (429 au-delà de 5). */
  private failures = 0

  constructor(private readonly now: () => number = Date.now) {}

  authorize(form: URLSearchParams): IamResponse {
    const p = (k: string) => form.get(k) ?? ''
    const redirectUri = p('redirect_uri')
    // Client ou redirect_uri non enregistrés : jamais de redirection, erreur affichée par iam.
    if (p('client_id') !== CLIENT_ID || !/^https?:\/\/[^/]+\/connexion\/retour$/.test(redirectUri)) {
      return oauthError(400, 'invalid_request')
    }
    const stateOk = STATE.test(p('state'))
    const back = (params: Record<string, string>) => {
      const u = new URL(redirectUri)
      for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v)
      if (stateOk) u.searchParams.set('state', p('state'))
      u.searchParams.set('iss', MOCK_ISSUER)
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
    // Suffixe de test « +ancien » : authentification datée de 10 min (ré-authentification, SEC02).
    const stale = p('username').endsWith('+ancien')
    const user = MOCK_USERS[p('username').replace(/\+ancien$/, '')]
    const secondOk = form.has('recovery_code') ? p('recovery_code') === DEMO_RECOVERY : p('totp') === DEMO_TOTP
    if (!user || user.tenant !== p('tenant') || p('password').normalize('NFKC') !== this.expectedPassword || !secondOk) {
      this.failures++
      return back({ error: 'access_denied' })
    }
    this.failures = 0
    const code = random(24)
    const authTime = stale ? this.now() - STALE_AUTH_MS : this.now()
    this.codes.set(code, { user, challenge: p('code_challenge'), redirectUri, exp: this.now() + CODE_TTL_MS, authTime })
    return back({ code })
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
      return this.issue(entry.user, entry.authTime)
    }
    if (grant === 'refresh_token') {
      if (form.has('refresh_token')) return oauthError(400, 'invalid_request')
      const value = cookies[REFRESH_COOKIE] ?? ''
      const entry = this.refreshes.get(value)
      this.refreshes.delete(value) // rotation
      if (!entry || entry.exp < this.now()) return oauthError(400, 'invalid_grant')
      return this.issue(entry.user, entry.authTime)
    }
    return oauthError(400, grant ? 'unsupported_grant_type' : 'invalid_request')
  }

  reauth(bearer: string | null, form: URLSearchParams): IamResponse {
    const s = bearer ? this.sessions.get(bearer) : undefined
    if (!s) return oauthError(401, 'access_denied')
    const secondOk = form.has('recovery_code')
      ? form.get('recovery_code') === DEMO_RECOVERY
      : form.get('totp') === DEMO_TOTP
    if ((form.get('password') ?? '').normalize('NFKC') !== this.expectedPassword || !secondOk) {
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

  /** Jeton connu et non révoqué (utilisé par les mocks d'API pour simuler un 401 après déconnexion). */
  isLive(bearer: string): boolean {
    return this.sessions.has(bearer)
  }

  private issue(user: MockUser, authTime: number): IamResponse {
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
