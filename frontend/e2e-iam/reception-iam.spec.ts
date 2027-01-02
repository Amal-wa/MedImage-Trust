import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { type Page } from '@playwright/test'
import { expect, test } from './observation'
import { nav } from '../e2e/fixtures'
import { bearer, call, dicomSynthetique, direct, importer, post, session } from './api'
import { ETAB_2, ETAB_3, account, currentStep, expectSession, sql, submit, totp } from './comptes'

/**
 * Émission et réception contre le vrai serveur, entre deux établissements : marquage, dépôt chiffré avec la
 * clé du destinataire, mode dégradé, charge. Après images-iam.spec.ts, qui attend l'établissement 2 encore vide et confirme
 * le TOTP de e2e-autre. Images fabriquées pendant le test, sans aucune donnée réelle.
 */

const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex')

async function emettre(page: Page, bouton: string): Promise<string> {
  const reponse = page.waitForResponse((r) => r.url().endsWith('/api/emissions') && r.request().method() === 'POST')
  await page.getByRole('button', { name: bouton }).click()
  const r = await reponse
  expect(r.status()).toBe(202)
  return ((await r.json()) as { id: string }).id
}

test.describe.serial('Émission et réception contre le vrai serveur', () => {
  let marquee = ''
  let degradee = ''
  let original = ''

  test('PWA : copie marquée, puis copie non marquée après avertissement ; dépôt sous la clé du destinataire', async ({ page, context }) => {
    await submit(page, { login: 'e2e-premier', recovery: account('e2e-premier').recoveryCodes[4]! })
    await expectSession(page)
    const headers = await session(page, context)
    const file = Buffer.from(dicomSynthetique(512, 512))
    original = sha256(file)
    const image = await importer(headers, file)
    const decision = await post(headers, `/images/${image.id}/decision-roni`, { decision: 'valider', aucunTexteIncruste: true })
    expect(decision.status).toBe(200)
    const petite = await importer(headers, Buffer.from(dicomSynthetique(64, 64)))
    expect(petite.etat).toBe('non_marquable')

    await nav(page, 'Émission clinique')
    await page.getByLabel('Image').selectOption(image.id)
    await page.getByLabel('Destinataire (spécialiste)').selectOption({ label: 'Specialiste E2E — Hopital E2E 2' })
    marquee = await emettre(page, 'Émettre la copie')
    await expect(page.getByTestId('emission-result')).toContainText('Émise', { timeout: 30_000 })

    await page.getByLabel('Image').selectOption(petite.id)
    await expect(page.getByTestId('avertissement-degrade')).toBeVisible()
    await page.getByLabel(/Je confirme l’émission en mode dégradé/).check()
    await expect(page.getByRole('button', { name: 'Émettre en mode dégradé' })).toBeDisabled()
    await expect(page.getByAltText(/Aperçu de l’image à examiner/)).toBeVisible()
    await page.getByLabel(/aucun texte n’y est visible/).check()
    degradee = await emettre(page, 'Émettre en mode dégradé')
    await expect(page.getByTestId('emission-result')).toContainText('mode dégradé', { timeout: 30_000 })

    for (const id of [marquee, degradee]) {
      expect(sql(`SELECT (r.kek_kid = k.kid) || ',' || (r.kek_kid <> e.kek_kid) || ',' || (r.file_id <> e.file_id) || ','
        || (r.tenant_id <> e.tenant_id) FROM reception r JOIN emission e ON e.id = r.emission_id
        JOIN kek_key k ON k.tenant_id = r.tenant_id AND k.status = 'active' WHERE e.id = '${id}'`)).toBe('true,true,true,true')
    }
    // Mode dégradé : événement et alerte dans la chaîne de l'émetteur, écrits avec le dépôt.
    expect(sql(`SELECT count(*) FROM audit_log a JOIN emission e ON e.tenant_id = a.tenant_id WHERE e.id = '${degradee}'
      AND (a.resource = 'EMISSION:${degradee}:atteste' AND a.actor = e.requested_by::text AND a.type = 'COPY_ISSUED_DEGRADED'
        OR a.type = 'ALERT_RAISED' AND a.resource = 'DEGRADED_EMISSION')`)).toBe('2')
  })

  test('RM05 AC09 F09 : overlay refusé par la PWA et par le serveur ; marquage impossible connu dès l’import, attestation exigée', async ({ page, context }) => {
    await submit(page, { login: 'e2e-premier', recovery: account('e2e-premier').recoveryCodes[5]! })
    await expectSession(page)
    const headers = await session(page, context)
    const causes: Record<string, string> = {}
    for (const cas of ['overlay', 'impossible'] as const) {
      const image = await importer(headers, Buffer.from(dicomSynthetique(512, 512, cas)))
      expect(image.etat).toBe('non_marquable')
      causes[cas] = image.id
    }
    const cause = (id: string) => sql(`SELECT not_markable_reason FROM image WHERE id = '${id}'`)
    expect([cause(causes.overlay!), cause(causes.impossible!)]).toEqual(['overlay_present', 'marquage_impossible'])

    await nav(page, 'Émission clinique')
    await page.getByLabel('Destinataire (spécialiste)').selectOption({ label: 'Specialiste E2E — Hopital E2E 2' })
    await page.getByLabel('Image').selectOption(causes.overlay!)
    await page.getByLabel(/Je confirme l’émission en mode dégradé/).check()
    await expect(page.getByLabel(/aucun texte n’y est visible/)).toHaveCount(0)
    await page.getByLabel('Raison de l’émission').selectOption('urgence')
    await page.getByRole('button', { name: 'Émettre en mode dégradé' }).click()
    await expect(page.getByText(/n’autorise pas la copie non marquée de cette image/)).toBeVisible()

    // Sans la PWA : l'attestation ne change rien pour l'overlay, et son absence arrête l'autre image.
    const destinataireId = sql(`SELECT recipient_id FROM emission WHERE id = '${degradee}'`)
    const demande = (imageId: string, plus: object) =>
      post(headers, '/emissions', { imageId, destinataireId, modeDegradeAccepte: true, ...plus })
    const refus = [
      await demande(causes.overlay!, { attestationAucunTexteVisible: true }),
      await demande(causes.impossible!, {}),
    ]
    expect(refus.map((r) => [r.status, (JSON.parse(r.body.toString('utf8')) as { type: string }).type])).toEqual([
      [409, 'urn:medimage:problem:burned-in-forbidden'],
      [409, 'urn:medimage:problem:attestation-required'],
    ])
    expect(sql(`SELECT count(*) FROM emission WHERE image_id IN ('${causes.overlay}', '${causes.impossible}')`)).toBe('0')
  })

  test('PWA : le destinataire voit, ouvre et télécharge ses copies ; jamais l’original', async ({ page }) => {
    const a = account('e2e-specialiste')
    await submit(page, { login: 'e2e-specialiste', etab: ETAB_2, totp: totp(a.totpSecret, currentStep()) })
    await expectSession(page)
    await nav(page, 'Boîte de réception')
    await expect(page.getByTestId('emetteur')).toHaveText(['Hopital E2E 1', 'Hopital E2E 1'])
    await expect(page.getByText('copie non marquée (mode dégradé)')).toHaveCount(1)
    await page.locator(`a[href$="/reception/${marquee}"]`).click()
    await expect(page.getByTestId('preview')).toBeVisible()
    const telechargement = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Télécharger la copie DICOM régénérée' }).click()
    const copie = await readFile(await (await telechargement).path())
    expect(copie.subarray(128, 132).toString('latin1')).toBe('DICM')
    expect(sha256(copie)).toBe(sql(`SELECT encode(copy_sha256, 'hex') FROM emission WHERE id = '${marquee}'`))
    expect(sha256(copie)).not.toBe(original)
    expect(sql(`SELECT string_agg(type, ',' ORDER BY seq) FROM audit_log WHERE resource LIKE '%${marquee}'
      AND tenant_id = '${a.tenant}'`)).toBe('COPY_ISSUED,COPY_VIEWED,COPY_DOWNLOADED')
  })

  test('SEC03 : ni l’émetteur ni un autre compte du même établissement ne lit la copie', async ({ page }) => {
    await submit(page, { login: 'e2e-autre', etab: ETAB_2, recovery: account('e2e-autre').recoveryCodes[0]! })
    await expectSession(page)
    const token = await bearer(page)
    const inconnue = await call(page, token, '/reception/00000000-0000-4000-8000-000000000000')
    expect(inconnue.status).toBe(404)
    for (const path of [`/reception/${marquee}`, `/reception/${marquee}/copie`, `/emissions/${marquee}`, '/reception']) {
      expect(await call(page, token, path)).toEqual(inconnue)
    }
  })

  test('deuxième personne exigée : la personne qui a importé ne peut pas valider ; une autre le peut', async ({ page, context }) => {
    await submit(page, { login: 'e2e-autre', etab: ETAB_2, recovery: account('e2e-autre').recoveryCodes[1]! })
    await expectSession(page)
    const headers = await session(page, context)
    const image = await importer(headers, Buffer.from(dicomSynthetique(512, 520)))
    const refus = await post(headers, `/images/${image.id}/decision-roni`, { decision: 'valider', aucunTexteIncruste: true })
    expect(refus.status).toBe(409)
    expect(refus.body.toString('utf8')).toContain('second-person-required')
    await nav(page, 'Import')
    await nav(page, 'Images et RONI')
    await page.locator(`a[href$="/images/${image.id}/roni"]`).click()
    await expect(page.getByTestId('autre-personne')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Valider la RONI' })).toHaveCount(0)
  })

  test('établissement sans clé : 503 « service non configuré », affiché, journalisé, avec alerte', async ({ page }) => {
    const a = account('e2e-sans-cle')
    await submit(page, { login: 'e2e-sans-cle', etab: ETAB_3, totp: totp(a.totpSecret, currentStep()) })
    await expectSession(page)
    await nav(page, 'Import')
    await page.getByLabel('Fichier DICOM à importer').setInputFiles({
      name: 'synthetique.dcm', mimeType: 'application/dicom', buffer: Buffer.from(dicomSynthetique(64, 64)),
    })
    await page.getByRole('button', { name: 'Importer', exact: true }).click()
    await expect(page.getByText(/Service non configuré/)).toBeVisible()
    // Alerte de ce refus seulement : la déclaration de l'établissement a déjà levé la sienne (A5:issuer_new, SEC-K05).
    expect(sql(`SELECT string_agg(type || ' ' || resource, ',' ORDER BY seq) FROM audit_log WHERE tenant_id = '${a.tenant}'
      AND (type = 'SERVICE_NOT_CONFIGURED' OR (type = 'ALERT_RAISED' AND resource = 'SERVICE_NOT_CONFIGURED'))`))
      .toBe('SERVICE_NOT_CONFIGURED SERVICE_NOT_CONFIGURED:kek_active,ALERT_RAISED SERVICE_NOT_CONFIGURED')
  })

  test('SEC08 : quatre émissions de 36 millions de pixels, trois envois et deux aperçus ensemble → chaque émission finit, serveur debout', async ({ page, context }) => {
    test.setTimeout(240_000)
    await submit(page, { login: 'e2e-charge', recovery: account('e2e-charge').recoveryCodes[0]! })
    await expectSession(page)
    const headers = await session(page, context)
    const file = Buffer.from(dicomSynthetique(6000, 6000).buffer)
    const image = await importer(headers, file)
    expect(image.etat).toBe('roni_proposee')
    expect((await post(headers, `/images/${image.id}/decision-roni`, { decision: 'valider', aucunTexteIncruste: true })).status).toBe(200)
    const destinataire = (JSON.parse((await direct('GET', '/destinataires?flux=clinique', headers)).body.toString('utf8')) as { id: string }[])[0]!.id
    const debut = performance.now()
    const demandes = await Promise.all(
      Array.from({ length: 4 }, () => post(headers, '/emissions', { imageId: image.id, destinataireId: destinataire, modeDegradeAccepte: false })),
    )
    expect(demandes.map((r) => r.status)).toEqual([202, 202, 202, 202])
    const ids = demandes.map((r) => (JSON.parse(r.body.toString('utf8')) as { id: string }).id)
    // Pire cas de mémoire : deux émissions calculées, trois envois et deux rendus à la fois.
    const digest = `sha-256=:${createHash('sha256').update(file).digest('base64')}:`
    const envois = Array.from({ length: 3 }, () =>
      direct('POST', '/images', { ...headers, 'Content-Type': 'application/dicom', 'Repr-Digest': digest }, file))
    const rendus = Array.from({ length: 2 }, () => direct('GET', `/images/${image.id}/apercu`, headers))
    const etats = () =>
      Promise.all(ids.map(async (id) => (JSON.parse((await direct('GET', `/emissions/${id}`, headers)).body.toString('utf8')) as { etat: string }).etat))
    await expect.poll(etats, { timeout: 180_000, intervals: [1000] }).toEqual(['emise', 'emise', 'emise', 'emise'])
    expect((await Promise.all(envois)).map((r) => r.status)).toEqual([201, 201, 201])
    for (const r of await Promise.all(rendus)) expect([200, 503]).toContain(r.status)
    process.stdout.write(`charge : quatre émissions de ${file.length} octets en ${Math.round(performance.now() - debut)} ms\n`)
  })
})
