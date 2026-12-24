import { getConfig } from '../config'
import { ApiError, kindForStatus, parseRetryAfter } from '../api/errors'
import { revokeAllObjectUrls } from '../ui/objectUrls'
import { canonicalRecoveryCode, normalizeLogin } from './credentials'
import { createPkce } from './pkce'
import { clearTransit, putTransit, takeTransit } from './pkceTransit'
import { clearAccessToken, getAccessToken, getSession, setAccessToken } from './tokenStore'

/**
 * Session OAuth 2.1 avec iam (SEC01, SEC02) : code d'autorisation + PKCE S256, jeton d'accès en mémoire,
 * rafraîchissement par le cookie HttpOnly __Host-mit-refresh (credentials: 'include' ; la PWA ne le lit jamais, pas
 * plus que __Secure-Fgp), ré-authentification (/reauth), déconnexion par révocation (/oauth/revoke) et purge.
 */

/** SEC02 : nouvelle authentification exigée avant une action critique si la dernière date de plus de 5 min. */
export const REAUTH_MAX_AGE_MS = 5 * 60 * 1000
/** Rafraîchissement anticipé : 60 s avant l'expiration du jeton de 5 min. */
const REFRESH_MARGIN_MS = 60 * 1000
const IAM_TIMEOUT_MS = 30 * 1000

let refreshTimer: ReturnType<typeof setTimeout> | undefined
let refreshInFlight: Promise<boolean> | null = null
let expiredHandler: () => void = () => {}
let lastEndReason: 'expired' | 'logout' | null = null

/** Appelé quand la session ne peut plus être prolongée (rafraîchissement refusé). */
export function setSessionExpiredHandler(h: () => void): void {
  expiredHandler = h
}

/** Motif de la dernière fin de session, lu une fois par l'écran de connexion. */
export function takeEndReason(): 'expired' | 'logout' | null {
  const r = lastEndReason
  lastEndReason = null
  return r
}

async function iamPost(path: string, form: Record<string, string>, withBearer = false): Promise<Response> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  const token = getAccessToken()
  if (withBearer && token) headers.Authorization = `Bearer ${token}`
  try {
    return await fetch(`${getConfig().iamOrigin}${path}`, {
      method: 'POST',
      headers,
      body: new URLSearchParams(form),
      credentials: 'include',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(IAM_TIMEOUT_MS),
    })
  } catch (e) {
    throw new ApiError(e instanceof DOMException && e.name === 'TimeoutError' ? 'timeout' : 'network')
  }
}

async function readAccessToken(res: Response): Promise<string> {
  const body = (await res.json()) as { access_token?: unknown; token_type?: unknown }
  if (typeof body.access_token !== 'string' || !/^[A-Za-z0-9._-]{1,4096}$/.test(body.access_token)) {
    throw new ApiError('server', { status: res.status })
  }
  return body.access_token
}

function iamError(res: Response): ApiError {
  const kind = kindForStatus(res.status)
  return new ApiError(kind === 'not_found' ? 'unauthenticated' : kind, {
    status: res.status,
    retryAfter: kind === 'busy' ? parseRetryAfter(res.headers.get('Retry-After')) : undefined,
  })
}

function install(token: string): void {
  const s = setAccessToken(token)
  scheduleRefresh(s.claims.exp)
}

function scheduleRefresh(exp: number, now: number = Date.now()): void {
  if (refreshTimer !== undefined) clearTimeout(refreshTimer)
  const delay = Math.max(5_000, exp - now - REFRESH_MARGIN_MS)
  refreshTimer = setTimeout(() => {
    void refresh().then((ok) => {
      if (!ok) {
        lastEndReason = 'expired'
        void purgeLocal().then(() => expiredHandler())
      }
    })
  }, delay)
}

// ---------------------------------------------------------------------------------------------- connexion

export interface LoginInput {
  tenant: string
  username: string
  password: string
  totp?: string
  recoveryCode?: string
}

export type FormSubmitter = (action: string, fields: Record<string, string>) => void

/** Envoi d'un formulaire POST par navigation de premier niveau (corps du formulaire, jamais l'URL). */
export const submitForm: FormSubmitter = (action, fields) => {
  const form = document.createElement('form')
  form.method = 'POST'
  form.action = action
  form.hidden = true
  for (const [name, value] of Object.entries(fields)) {
    const input = document.createElement('input')
    input.type = 'hidden'
    input.name = name
    input.value = value
    form.append(input)
  }
  document.body.append(form)
  form.submit()
}

/**
 * Étape 1 : PKCE S256, puis formulaire POST vers iam /oauth/authorize. Le mot de passe part tel que saisi, dans le
 * corps du formulaire, sous TLS (SEC02) : jamais dans l'URL, un journal ni le stockage du navigateur.
 */
export async function startLogin(input: LoginInput, submit: FormSubmitter = submitForm): Promise<void> {
  const cfg = getConfig()
  // Contrat iam (auth/credentials.ts) : identifiant en minuscules, code de secours sous sa forme canonique.
  const recoveryCode = input.recoveryCode ? (canonicalRecoveryCode(input.recoveryCode) ?? input.recoveryCode) : null
  const pkce = await createPkce()
  putTransit({ verifier: pkce.verifier, state: pkce.state })
  const fields: Record<string, string> = {
    response_type: 'code',
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    state: pkce.state,
    code_challenge: pkce.challenge,
    code_challenge_method: 'S256',
    tenant: input.tenant,
    username: normalizeLogin(input.username),
    password: input.password,
  }
  if (recoveryCode) fields.recovery_code = recoveryCode
  else fields.totp = input.totp ?? ''
  submit(`${cfg.iamOrigin}/oauth/authorize`, fields)
}

export type CallbackResult =
  | { ok: true }
  | { ok: false; reason: 'refused' | 'state' | 'busy' | 'unavailable'; retryAfter?: number }

/**
 * Étape 2, sur /connexion/retour. Le transit PKCE est lu puis effacé dans tous les cas. Le state est contrôlé avant
 * tout, erreur comprise (RFC 6749 §4.1.2.1 : iam renvoie error et state) : une réponse dont le state ne correspond
 * pas est écartée. Erreur d'iam : message générique, sans détail. Sinon, échange du code (PKCE) contre le jeton.
 */
export async function completeLogin(search: string): Promise<CallbackResult> {
  const params = new URLSearchParams(search)
  const transit = takeTransit()
  const state = params.get('state')
  if (!transit || !state || state !== transit.state) return { ok: false, reason: 'state' }
  // RFC 9207 : réponse d'un autre émetteur, sans émetteur ou avec deux → refus, rien n'est envoyé à iam.
  const cfg = getConfig()
  const issuers = params.getAll('iss')
  if (issuers.length !== 1 || issuers[0] !== cfg.iamOrigin) return { ok: false, reason: 'state' }
  const error = params.get('error')
  if (error !== null) return { ok: false, reason: error === 'temporarily_unavailable' ? 'busy' : 'refused' }
  const code = params.get('code')
  if (!code) return { ok: false, reason: 'state' }
  let res: Response
  try {
    res = await iamPost('/oauth/token', {
      grant_type: 'authorization_code',
      code,
      redirect_uri: cfg.redirectUri,
      code_verifier: transit.verifier,
      client_id: cfg.clientId,
    })
  } catch {
    return { ok: false, reason: 'unavailable' }
  }
  if (!res.ok) {
    const err = iamError(res)
    if (err.kind === 'busy') return { ok: false, reason: 'busy', retryAfter: err.retryAfter }
    return { ok: false, reason: res.status >= 500 ? 'unavailable' : 'refused' }
  }
  install(await readAccessToken(res))
  return { ok: true }
}

/** Rafraîchissement par cookie HttpOnly ; une seule requête à la fois, aucun nouvel essai en cas d'échec. */
export function refresh(): Promise<boolean> {
  refreshInFlight ??= (async () => {
    try {
      const res = await iamPost('/oauth/token', { grant_type: 'refresh_token', client_id: getConfig().clientId })
      if (!res.ok) return false
      install(await readAccessToken(res))
      return true
    } catch {
      return false
    } finally {
      refreshInFlight = null
    }
  })()
  return refreshInFlight
}

/** Au démarrage (rechargement de la page) : une seule tentative de reprise de session par le cookie. */
export async function restoreSession(): Promise<boolean> {
  if (getSession()) return true
  return refresh()
}

// ------------------------------------------------------------------------------------ ré-authentification

export function needsReauth(now: number = Date.now()): boolean {
  const s = getSession()
  if (!s) return true
  return s.claims.authTime === undefined || now - s.claims.authTime > REAUTH_MAX_AGE_MS
}

/** POST /reauth (mot de passe tel que saisi + TOTP ou code de secours) : nouveau jeton avec auth_time à jour. */
export async function reauthenticate(password: string, second: { totp?: string; recoveryCode?: string }): Promise<void> {
  const form: Record<string, string> = { password }
  if (second.recoveryCode) form.recovery_code = second.recoveryCode
  else form.totp = second.totp ?? ''
  const res = await iamPost('/reauth', form, true)
  if (!res.ok) throw iamError(res)
  install(await readAccessToken(res))
}

// ------------------------------------------------------------------------------------------- déconnexion

/** Purge locale : mémoire, minuteur, transit PKCE, URL blob:, caches hors précache de l'app shell. */
export async function purgeLocal(): Promise<void> {
  if (refreshTimer !== undefined) clearTimeout(refreshTimer)
  refreshTimer = undefined
  clearAccessToken()
  clearTransit()
  revokeAllObjectUrls()
  if ('caches' in globalThis) {
    try {
      const names = await caches.keys()
      await Promise.all(names.filter((n) => !n.startsWith('workbox-precache')).map((n) => caches.delete(n)))
    } catch {
      // Cache Storage indisponible : rien à purger
    }
  }
}

/**
 * Déconnexion : révocation côté iam, toujours tentée, même sans jeton d'accès en mémoire. iam révoque le jeton
 * présenté et la famille du cookie de rafraîchissement (credentials: 'include', Origin posée par le navigateur), puis
 * efface les cookies. La purge locale suit dans tous les cas. Appels simultanés (plusieurs 401) : une seule
 * révocation. `reason` : motif affiché par l'écran de connexion.
 */
let logoutInFlight: Promise<void> | null = null

export function logout(reason: 'logout' | 'expired' = 'logout'): Promise<void> {
  logoutInFlight ??= (async () => {
    try {
      await iamPost('/oauth/revoke', {}, true)
    } catch {
      // iam injoignable : la purge locale a lieu quand même ; le jeton expire en 5 min au plus
    } finally {
      lastEndReason = reason
      await purgeLocal()
      logoutInFlight = null
    }
  })()
  return logoutInFlight
}
