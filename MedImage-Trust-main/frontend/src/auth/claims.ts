import { ROLES, type Role } from '../api/types'

/**
 * Lecture des revendications d'un jeton PASETO v4.public (v4.public.<base64url(message ‖ signature)>[.<pied>]).
 * La PWA NE vérifie PAS la signature : ces valeurs servent uniquement à l'affichage (menus selon le rôle) et à
 * l'anticipation (expiration, auth_time). Le contrôle réel reste côté serveur (SEC03).
 */
export interface Claims {
  sub: string
  tid: string
  roles: Role[]
  etab: string | undefined
  /** Dernière authentification forte (SEC02 : ré-authentification au-delà de 5 min). */
  authTime: number | undefined
  exp: number
  jti: string | undefined
}

const SIGNATURE_BYTES = 64

export function base64UrlToBytes(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('base64url invalide')
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function instant(v: unknown): number | undefined {
  if (typeof v !== 'string') return undefined
  const t = Date.parse(v)
  return Number.isNaN(t) ? undefined : t
}

export function readClaims(token: string): Claims {
  const parts = token.split('.')
  if (parts.length < 3 || parts.length > 4 || parts[0] !== 'v4' || parts[1] !== 'public') {
    throw new Error('jeton non PASETO v4.public')
  }
  const raw = base64UrlToBytes(parts[2] ?? '')
  if (raw.length <= SIGNATURE_BYTES) throw new Error('jeton tronqué')
  const message = new TextDecoder('utf-8', { fatal: true }).decode(raw.subarray(0, raw.length - SIGNATURE_BYTES))
  const o: unknown = JSON.parse(message)
  if (!o || typeof o !== 'object') throw new Error('revendications invalides')
  const c = o as Record<string, unknown>
  const exp = instant(c.exp)
  if (typeof c.sub !== 'string' || typeof c.tid !== 'string' || exp === undefined) {
    throw new Error('revendications incomplètes')
  }
  const roles = Array.isArray(c.roles) ? c.roles.filter((r): r is Role => ROLES.includes(r as Role)) : []
  return {
    sub: c.sub,
    tid: c.tid,
    roles,
    etab: typeof c.etab === 'string' ? c.etab : undefined,
    authTime: instant(c.auth_time),
    exp,
    jti: typeof c.jti === 'string' ? c.jti : undefined,
  }
}
