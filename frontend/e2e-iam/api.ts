import { createHash } from 'node:crypto'
import { request as httpsRequest } from 'node:https'
import { expect, type BrowserContext, type Page } from '@playwright/test'
import { nav } from '../e2e/fixtures'
import { noter } from './observation'

/**
 * Fichier DICOM synthétique (CT, 12 bits, Explicit VR Little Endian) : fond bruité vers 200, ellipse claire vers 2000.
 * `overlay` : l'image déclare un overlay. `impossible` : 16 bits et fond à 0, une zone est trouvée mais aucun marquage n'est possible.
 */
export function dicomSynthetique(rows: number, cols: number, cas?: 'overlay' | 'impossible'): Uint8Array<ArrayBuffer> {
  const seize = cas === 'impossible'
  const ascii = (t: string) => Array.from(t, (c) => c.charCodeAt(0))
  const u16 = (v: number) => [v & 255, (v >> 8) & 255]
  const u32 = (v: number) => [...u16(v & 0xffff), ...u16(v >>> 16)]
  const element = (group: number, el: number, vr: string, value: number[]) => {
    const v = value.length % 2 ? [...value, vr === 'UI' ? 0 : 32] : value
    return [...u16(group), ...u16(el), ...ascii(vr), ...u16(v.length), ...v]
  }
  const meta = [
    ...u16(2), ...u16(1), ...ascii('OB'), 0, 0, ...u32(2), 0, 1,
    ...element(2, 2, 'UI', ascii('1.2.840.10008.5.1.4.1.1.2')),
    ...element(2, 3, 'UI', ascii('2.25.1234567890123456789')),
    ...element(2, 0x10, 'UI', ascii('1.2.840.10008.1.2.1')),
    ...element(2, 0x12, 'UI', ascii('2.25.1')),
  ]
  const head = [
    ...new Array<number>(128).fill(0), ...ascii('DICM'),
    ...element(2, 0, 'UL', u32(meta.length)), ...meta,
    ...element(8, 0x16, 'UI', ascii('1.2.840.10008.5.1.4.1.1.2')),
    ...element(8, 0x18, 'UI', ascii('2.25.1234567890123456789')),
    ...element(8, 0x60, 'CS', ascii('CT')),
    ...element(0x10, 0x10, 'PN', ascii('PATIENT^SYNTHETIQUE')),
    ...element(0x20, 0x0d, 'UI', ascii('2.25.11')),
    ...element(0x20, 0x0e, 'UI', ascii('2.25.12')),
    ...element(0x28, 2, 'US', u16(1)),
    ...element(0x28, 4, 'CS', ascii('MONOCHROME2')),
    ...element(0x28, 0x10, 'US', u16(rows)),
    ...element(0x28, 0x11, 'US', u16(cols)),
    ...element(0x28, 0x100, 'US', u16(16)),
    ...element(0x28, 0x101, 'US', u16(seize ? 16 : 12)),
    ...element(0x28, 0x102, 'US', u16(seize ? 15 : 11)),
    ...element(0x28, 0x103, 'US', u16(0)),
    ...(cas === 'overlay' ? element(0x6000, 0x10, 'US', u16(8)) : []),
    ...u16(0x7fe0), ...u16(0x10), ...ascii('OW'), 0, 0, ...u32(rows * cols * 2),
  ]
  const out = new Uint8Array(head.length + rows * cols * 2)
  out.set(head)
  let seed = 0x4d4954
  let at = head.length
  for (let r = 0; r < rows; r++) {
    const dr = (r - rows / 2) / (rows * 0.3)
    for (let c = 0; c < cols; c++) {
      const dc = (c - cols / 2) / (cols * 0.37)
      seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff
      const noise = (seed >> 12) % 81
      const corps = dr * dr + dc * dc <= 1
      const v = seize ? (corps ? 30_000 + noise * 50 : 0) : corps ? 1800 + noise * 5 : 160 + noise
      out[at++] = v & 255
      out[at++] = v >> 8
    }
  }
  return out
}

export const API = 'https://api.medimage.localhost/api'

/** Jeton d'accès de la session, lu dans une requête de la PWA (il ne sort pas de la mémoire de la page). */
export async function bearer(page: Page): Promise<string> {
  const sent = page.waitForRequest((r) => r.url() === `${API}/images` && r.method() === 'GET')
  await nav(page, 'Images et RONI')
  const token = (await (await sent).allHeaders())['authorization']
  expect(token).toMatch(/^Bearer /)
  return token!
}

/**
 * Appel de l'api depuis la page (mêmes règles CORS que la PWA), avec le cookie d'empreinte. Le numéro de corrélation,
 * propre à chaque requête, est retiré du corps pour comparer deux refus.
 */
export async function call(
  page: Page, token: string, path: string, credentials: RequestCredentials = 'include',
): Promise<{ status: number; body: string }> {
  return page.evaluate(
    async ({ url, auth, credentials }) => {
      const r = await fetch(url, { headers: { Authorization: auth }, credentials })
      return { status: r.status, body: (await r.text()).replace(/,?"correlationId":"[^"]*"/, '') }
    },
    { url: `${API}${path}`, auth: token, credentials },
  )
}

/**
 * Appel de l'api hors du navigateur, une connexion par appel : un navigateur enchaîne les gros envois au lieu de les
 * faire en même temps. Certificat du serveur validé (NODE_EXTRA_CA_CERTS, e2e-iam/tls.ts) ; aucune réponse perdue n'est tolérée (le test échoue).
 */
export function direct(
  method: string, path: string, headers: Record<string, string>, body?: Buffer, port = 443,
): Promise<{ status: number; ms: number; retryAfter: string | undefined; type: string | undefined; body: Buffer }> {
  const start = performance.now()
  return new Promise((resolve, reject) => {
    const request = httpsRequest(
      {
        host: '127.0.0.1', port, servername: 'api.medimage.localhost', agent: false,
        method, path: `/api${path}`, timeout: 100_000,
        headers: { Host: 'api.medimage.localhost', ...headers, ...(body ? { 'Content-Length': String(body.length) } : {}) },
      },
      (response) => {
        const parts: Buffer[] = []
        response.on('data', (d: Buffer) => parts.push(d))
        response.on('error', reject)
        response.on('end', () => {
          const status = response.statusCode ?? 0
          const type = response.headers['content-type']
          const received = Buffer.concat(parts)
          noter({ methode: method, url: `${API}${path}`, status, type, corps: type?.includes('json') || !received.length ? received.toString('utf8') : undefined })
          resolve({ status, ms: Math.round(performance.now() - start), retryAfter: response.headers['retry-after'], type, body: received })
        })
      },
    )
    request.on('timeout', () => request.destroy(new Error('délai dépassé')))
    request.on('error', reject)
    request.end(body)
  })
}

/** Jeton d'une page dont le compte ne voit aucune image (chercheur, responsable sécurité), lu dans la requête `path`. */
export async function bearerFrom(page: Page, lien: Parameters<typeof nav>[1], path: string): Promise<string> {
  const sent = page.waitForRequest((r) => r.url() === `${API}${path}` && r.method() === 'GET')
  await nav(page, lien)
  const token = (await (await sent).allHeaders())['authorization']
  expect(token).toMatch(/^Bearer /)
  return token!
}

/** En-têtes des appels directs, avec la session de la page. */
export async function session(page: Page, context: BrowserContext, token?: string): Promise<Record<string, string>> {
  const authorization = token ?? (await bearer(page))
  const cookies = await context.cookies('https://api.medimage.localhost')
  return { Authorization: authorization, Cookie: cookies.map((c) => `${c.name}=${c.value}`).join('; ') }
}

/** Envoi conforme d'un fichier DICOM, hors du navigateur. */
export const envoyer = (headers: Record<string, string>, path: string, file: Buffer) =>
  direct('POST', path, {
    ...headers, 'Content-Type': 'application/dicom',
    'Repr-Digest': `sha-256=:${createHash('sha256').update(file).digest('base64')}:`,
  }, file)

export async function importer(headers: Record<string, string>, file: Buffer): Promise<{ id: string; etat: string }> {
  const r = await envoyer(headers, '/images', file)
  expect(r.status).toBe(201)
  return JSON.parse(r.body.toString('utf8')) as { id: string; etat: string }
}

export const post = (headers: Record<string, string>, path: string, body: unknown) =>
  direct('POST', path, { ...headers, 'Content-Type': 'application/json' }, Buffer.from(JSON.stringify(body)))
