import { createHash } from 'node:crypto'
import { request as httpsRequest } from 'node:https'
import { expect, test, type Page } from '@playwright/test'
import { nav } from '../e2e/fixtures'
import { ETAB_2, account, currentStep, expectSession, sql, submit, totp } from './comptes'

/**
 * Import et RONI contre le vrai serveur (phase 2) : PWA, api, magasin des KEK, PostgreSQL, fichier chiffré. Images
 * fabriquées pendant le test, sans aucune donnée réelle.
 */

/**
 * Fichier DICOM synthétique (CT, 12 bits, Explicit VR Little Endian) : fond bruité vers 200, ellipse claire vers 2000.
 */
function dicomSynthetique(rows: number, cols: number): Uint8Array<ArrayBuffer> {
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
    ...element(0x28, 0x101, 'US', u16(12)),
    ...element(0x28, 0x102, 'US', u16(11)),
    ...element(0x28, 0x103, 'US', u16(0)),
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
      const v = dr * dr + dc * dc <= 1 ? 1800 + noise * 5 : 160 + noise
      out[at++] = v & 255
      out[at++] = v >> 8
    }
  }
  return out
}

const API = 'https://api.medimage.localhost/api'

/** Jeton d'accès de la session, lu dans une requête de la PWA (il ne sort pas de la mémoire de la page). */
async function bearer(page: Page): Promise<string> {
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
async function call(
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
 * faire en même temps. Certificat autosigné du banc ; aucune réponse perdue n'est tolérée (le test échoue).
 */
function direct(
  method: string, path: string, headers: Record<string, string>, body?: Buffer,
): Promise<{ status: number; ms: number; retryAfter: string | undefined; body: Buffer }> {
  const start = performance.now()
  return new Promise((resolve, reject) => {
    const request = httpsRequest(
      {
        host: '127.0.0.1', port: 443, servername: 'api.medimage.localhost', rejectUnauthorized: false, agent: false,
        method, path: `/api${path}`, timeout: 100_000,
        headers: { Host: 'api.medimage.localhost', ...headers, ...(body ? { 'Content-Length': String(body.length) } : {}) },
      },
      (response) => {
        const parts: Buffer[] = []
        response.on('data', (d: Buffer) => parts.push(d))
        response.on('error', reject)
        response.on('end', () =>
          resolve({
            status: response.statusCode ?? 0, ms: Math.round(performance.now() - start),
            retryAfter: response.headers['retry-after'], body: Buffer.concat(parts),
          }),
        )
      },
    )
    request.on('timeout', () => request.destroy(new Error('délai dépassé')))
    request.on('error', reject)
    request.end(body)
  })
}

test.describe.serial('Import et RONI contre le vrai serveur', () => {
  let imageId = ''

  test('import, aperçu, masque, attestation et validation par la PWA ; rien du fichier en base', async ({ page }) => {
    await submit(page, { login: 'e2e-premier', recovery: account('e2e-premier').recoveryCodes[2]! })
    await expectSession(page)
    const file = Buffer.from(dicomSynthetique(512, 512))
    await nav(page, 'Import')
    await page.getByLabel('Fichier DICOM à importer').setInputFiles({ name: 'synthetique.dcm', mimeType: 'application/dicom', buffer: file })
    await page.getByRole('button', { name: 'Importer', exact: true }).click()
    await expect(page.getByTestId('etat-image')).toHaveText('RONI proposée, à valider', { timeout: 20_000 })
    const sha256 = createHash('sha256').update(file).digest('hex')
    imageId = sql(`SELECT id FROM image WHERE encode(sha256, 'hex') = '${sha256}' ORDER BY imported_at DESC LIMIT 1`)
    expect(imageId).toMatch(/^[0-9a-f-]{36}$/)
    const reference = await page.getByTestId('reference-dossier').innerText()
    expect(reference).toBe(sql(`SELECT case_ref FROM image WHERE id = '${imageId}'`))
    await page.getByRole('link', { name: /Examiner et valider/ }).click()
    await expect(page.getByTestId('preview')).toBeVisible()
    await expect(page.getByTestId('roni-overlay')).toBeVisible()
    const valider = page.getByRole('button', { name: 'Valider la RONI' })
    await expect(valider).toBeDisabled()
    await page.getByLabel(/aucun texte n’est incrusté/).check()
    await valider.click()
    await expect(page.getByTestId('etat-image')).toHaveText('Marquable (RONI validée)')
    expect(sql(`SELECT decision || no_burned_text FROM roni_decision WHERE image_id = '${imageId}'`)).toBe('validertrue')
    expect(sql(`SELECT count(*) FROM audit_log WHERE resource LIKE '%${imageId}'`)).toBe('2')
    for (const table of ['image', 'roni_decision', 'audit_log']) {
      expect(sql(`SELECT count(*) FROM ${table} t WHERE t::text ILIKE '%SYNTHETIQUE%'`)).toBe('0')
    }
  })

  test('SEC03 : image d’un autre établissement introuvable, comme une image inexistante', async ({ page }) => {
    const a = account('e2e-autre')
    await submit(page, { login: 'e2e-autre', etab: ETAB_2, totp: totp(a.totpSecret, currentStep()) })
    await expectSession(page)
    const token = await bearer(page)
    expect(await call(page, token, '/images')).toEqual({ status: 200, body: '[]' })
    // Jeton volé, sans le cookie d'empreinte du navigateur : refusé.
    expect((await call(page, token, '/images', 'omit')).status).toBe(401)
    const unknown = await call(page, token, '/images/00000000-0000-4000-8000-000000000000')
    expect(unknown.status).toBe(404)
    for (const path of ['', '/apercu', '/roni-masque']) {
      expect(await call(page, token, `/images/${imageId}${path}`)).toEqual(unknown)
    }
  })

  test('SEC08 : cinq envois simultanés de 36 millions de pixels et quatre rendus → 201 ou 503, serveur debout', async ({ page, context }) => {
    test.setTimeout(180_000)
    await submit(page, { login: 'e2e-premier', recovery: account('e2e-premier').recoveryCodes[3]! })
    await expectSession(page)
    const token = await bearer(page)
    const cookies = await context.cookies('https://api.medimage.localhost')
    const headers = { Authorization: token, Cookie: cookies.map((c) => `${c.name}=${c.value}`).join('; ') }
    const file = Buffer.from(dicomSynthetique(6000, 6000).buffer)
    const digest = `sha-256=:${createHash('sha256').update(file).digest('base64')}:`
    const send = () =>
      direct('POST', '/images', { ...headers, 'Content-Type': 'application/dicom', 'Repr-Digest': digest }, file)
    const first = await send()
    expect(first.status).toBe(201)
    const id = (JSON.parse(first.body.toString('utf8')) as { id: string }).id
    const [sent, views] = await Promise.all([
      Promise.all(Array.from({ length: 5 }, send)),
      Promise.all(['apercu', 'roni-masque', 'apercu', 'roni-masque'].map((v) => direct('GET', `/images/${id}/${v}`, headers))),
    ])
    process.stdout.write(
      `charge : ${file.length} octets ; seul ${first.ms} ms ; envois ${sent.map((r) => `${r.status} (${r.ms} ms)`).join(', ')} ; ` +
        `rendus ${views.map((r) => `${r.status} (${r.ms} ms)`).join(', ')}\n`,
    )
    expect(sent.filter((r) => r.status === 201).length).toBeGreaterThanOrEqual(3)
    for (const r of [...sent, ...views]) {
      expect([200, 201, 503]).toContain(r.status)
      if (r.status === 503) expect(r.retryAfter).toBe('15')
    }
    expect(views.filter((r) => r.status === 200).length).toBeGreaterThanOrEqual(2)
    expect((await direct('GET', '/images', headers)).status).toBe(200)
  })
})
