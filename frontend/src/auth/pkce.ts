import { bytesToBase64Url } from './claims'

/** PKCE S256 (RFC 7636, OAuth 2.1) : vérificateur de 32 octets aléatoires, défi = base64url(SHA-256(vérificateur)). */
export function randomToken(bytes = 32): string {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(bytes)))
}

export async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  return bytesToBase64Url(new Uint8Array(digest))
}

export interface PkcePair {
  verifier: string
  challenge: string
  state: string
}

export async function createPkce(): Promise<PkcePair> {
  const verifier = randomToken(32)
  return { verifier, challenge: await s256(verifier), state: randomToken(16) }
}
