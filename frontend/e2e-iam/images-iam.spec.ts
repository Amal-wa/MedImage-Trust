import { createHash } from 'node:crypto'
import { expect, test } from './observation'
import { nav } from '../e2e/fixtures'
import { bearer, call, dicomSynthetique, direct } from './api'
import { ETAB_2, account, currentStep, expectSession, sql, submit, totp } from './comptes'

/**
 * Import et RONI contre le vrai serveur : PWA, api, magasin des KEK, PostgreSQL, fichier chiffré. Images
 * fabriquées pendant le test, sans aucune donnée réelle.
 */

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
    expect(await call(page, token, '/images')).toEqual({ status: 200, body: '{"images":[]}' })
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
    // Compte des scénarios de charge, première connexion : TOTP.
    await submit(page, { login: 'e2e-charge', totp: totp(account('e2e-charge').totpSecret, currentStep()) })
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
    const compte = () => sql("SELECT coalesce(sum(errors), 0) FROM server_error_minute WHERE application = 'api'")
    const avant = Number(compte())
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
    // SEC-R04 : chaque 503 est compté en base, par une tâche du serveur, après la réponse.
    const occupes = [...sent, ...views].filter((r) => r.status === 503).length
    await expect.poll(() => Number(compte()), { timeout: 10_000 }).toBe(avant + occupes)
  })
})
