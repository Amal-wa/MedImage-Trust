import { getConfig } from '../config'
import { parseRetryAfter } from '../api/errors'

/**
 * Activation d'un compte (iam, /activation/debut et /activation/fin) : sans jeton d'accès. Le cookie de rafraîchissement, s'il y
 * en a un, est joint : iam reconnaît ainsi une activation faite dans la session de l'administrateur, et alerte. Il ne donne aucun
 * droit ici. Code d'activation, mot de passe, secret TOTP et codes de secours ne sont ni journalisés, ni stockés, ni placés dans
 * une URL.
 */
export interface Claim {
  tenant: string
  identifiant: string
  code: string
}

export type MotifMotDePasse = 'too_short' | 'too_long' | 'common' | 'context_word'

export type Refus =
  /** Cause volontairement inconnue : établissement, identifiant, code ou mot de passe actuel. */
  | { ok: false; reason: 'refused' }
  | { ok: false; reason: 'password'; motif: MotifMotDePasse | null }
  | { ok: false; reason: 'totp' }
  | { ok: false; reason: 'busy'; retryAfter: number | undefined }
  | { ok: false; reason: 'unavailable' }

export type Debut = { ok: true; secret: string; otpauthUri: string; nouveau: boolean } | Refus
export type Fin = { ok: true; codesSecours: string[] } | Refus

const RULE = /^[A-HJKMNP-Z2-9]{16}$/
const MOTIFS: readonly string[] = ['too_short', 'too_long', 'common', 'context_word']

/** Forme canonique d'un code d'activation (comme iam), ou null s'il ne peut pas en être un. */
export function canonicalActivationCode(input: string): string | null {
  if (input.length > 32) return null
  const s = input.replace(/[ -]/g, '').toUpperCase()
  return RULE.test(s) ? s : null
}

async function activationPost(path: '/activation/debut' | '/activation/fin', body: unknown): Promise<Record<string, unknown> | Refus> {
  let res: Response
  let data: Record<string, unknown>
  try {
    res = await fetch(`${getConfig().iamOrigin}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body),
      credentials: 'include',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(30_000),
    })
    const parsed: unknown = await res.json()
    data = parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {}
  } catch {
    return { ok: false, reason: 'unavailable' }
  }
  if (res.ok) return data
  if (res.status === 429) return { ok: false, reason: 'busy', retryAfter: parseRetryAfter(res.headers.get('Retry-After')) }
  if (res.status === 422 && data.error === 'totp_refuse') return { ok: false, reason: 'totp' }
  if (res.status === 422 && data.error === 'mot_de_passe_refuse') {
    const motif = typeof data.motif === 'string' && MOTIFS.includes(data.motif) ? (data.motif as MotifMotDePasse) : null
    return { ok: false, reason: 'password', motif }
  }
  return { ok: false, reason: res.status >= 500 ? 'unavailable' : 'refused' }
}

const isRefus = (r: Record<string, unknown> | Refus): r is Refus => 'ok' in r

export async function commencerActivation(claim: Claim): Promise<Debut> {
  const r = await activationPost('/activation/debut', claim)
  if (isRefus(r)) return r
  const uri = typeof r.otpauthUri === 'string' ? r.otpauthUri : ''
  const secret = /^otpauth:\/\/totp\/[^?]+\?(?:.*&)?secret=([A-Z2-7]{16,64})(?:&|$)/.exec(uri)?.[1]
  if (!secret || (r.motDePasse !== 'nouveau' && r.motDePasse !== 'actuel')) return { ok: false, reason: 'unavailable' }
  return { ok: true, secret, otpauthUri: uri, nouveau: r.motDePasse === 'nouveau' }
}

export async function terminerActivation(claim: Claim, motDePasse: string, totp: string): Promise<Fin> {
  const r = await activationPost('/activation/fin', { ...claim, motDePasse, totp })
  if (isRefus(r)) return r
  const codes = r.codesSecours
  if (!Array.isArray(codes) || !codes.every((c): c is string => typeof c === 'string')) {
    return { ok: false, reason: 'unavailable' }
  }
  return { ok: true, codesSecours: codes }
}
