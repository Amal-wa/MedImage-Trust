import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { type Page } from '@playwright/test'
import { expect, test } from './observation'
import { nav } from '../e2e/fixtures'
import { bearerFrom, dicomSynthetique, direct, envoyer, importer, post, session } from './api'
import { ETAB_2, account, currentStep, expectSession, sql, submit, totp } from './comptes'

/**
 * Export de recherche, vérification, extraction du lien et analyse d'une fuite contre le vrai serveur. Images
 * fabriquées pendant le test, celle de 36 millions de pixels comprise : aucune image d'un autre scénario.
 */

const LIGNES = 512
const COLONNES = 528
const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex')
const fichier = (buffer: Buffer) => ({ name: 'copie.dcm', mimeType: 'application/dicom', buffer })

async function verifier(page: Page, buffer: Buffer): Promise<void> {
  await page.getByLabel('Copie DICOM à vérifier').setInputFiles(fichier(buffer))
  await page.getByRole('button', { name: 'Vérifier', exact: true }).click()
}

test.describe.serial('Recherche, vérification, extraction et analyse contre le vrai serveur', () => {
  let image = ''
  let grande = ''
  let exportId = ''
  let original: Buffer
  let copie: Buffer

  test('P2 : export de recherche par la PWA, après attestation', async ({ page, context }) => {
    await submit(page, { login: 'e2e-premier', recovery: account('e2e-premier').recoveryCodes[6]! })
    await expectSession(page)
    const headers = await session(page, context)
    original = Buffer.from(dicomSynthetique(LIGNES, COLONNES))
    image = (await importer(headers, original)).id
    expect((await post(headers, `/images/${image}/decision-roni`, { decision: 'valider', aucunTexteIncruste: true })).status).toBe(200)

    await nav(page, 'Export de recherche')
    await page.getByLabel('Image').selectOption(image)
    await page.getByLabel('Laboratoire').selectOption({ label: 'Laboratoire E2E — Hopital E2E 2' })
    await page.getByLabel('Protocole').selectOption({ label: 'Protocole E2E' })
    await expect(page.getByTestId('preview')).toBeVisible()
    const bouton = page.getByRole('button', { name: 'Exporter vers le laboratoire' })
    await expect(bouton).toBeDisabled()
    await page.getByLabel(/aucun identifiant n’est incrusté/).check()
    const reponse = page.waitForResponse((r) => r.url().endsWith('/api/exports-recherche') && r.request().method() === 'POST')
    await bouton.click()
    const r = await reponse
    expect(r.status()).toBe(202)
    exportId = ((await r.json()) as { id: string }).id
    await expect(page.getByTestId('emission-result')).toContainText('Émise', { timeout: 30_000 })
  })

  test('P2 : le chercheur télécharge une copie sans aucun identifiant de l’original', async ({ page }) => {
    const a = account('e2e-chercheur')
    await submit(page, { login: 'e2e-chercheur', etab: ETAB_2, totp: totp(a.totpSecret, currentStep()) })
    await expectSession(page)
    await nav(page, 'Boîte de réception')
    await page.locator(`a[href$="/reception/${exportId}"]`).click()
    const telechargement = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Télécharger la copie DICOM régénérée' }).click()
    copie = await readFile(await (await telechargement).path())
    expect(sha256(copie)).toBe(sql(`SELECT encode(copy_sha256, 'hex') FROM emission WHERE id = '${exportId}'`))
    // Nom, SOP, étude et série de l'original (dicomSynthetique) : présents dans l'original, absents de la copie.
    for (const identifiant of ['PATIENT^SYNTHETIQUE', '2.25.1234567890123456789', '2.25.11', '2.25.12']) {
      const entete = (b: Buffer) => b.subarray(0, b.length - LIGNES * COLONNES * 2).toString('latin1')
      expect(entete(original)).toContain(identifiant)
      if (identifiant.length > 8) expect(entete(copie)).not.toContain(identifiant)
      else expect(entete(copie).split('\0').join(' ').split(/[^0-9.]+/)).not.toContain(identifiant)
    }
  })

  test('P5 : extraction du lien par un clinicien habilité ; copie altérée ou inconnue → introuvable', async ({ page }) => {
    await submit(page, { login: 'e2e-premier', recovery: account('e2e-premier').recoveryCodes[7]! })
    await expectSession(page)
    await nav(page, 'Extraction du lien')
    await page.getByLabel(/Copie DICOM/).setInputFiles(fichier(copie))
    await page.getByRole('button', { name: /Extraire/ }).click()
    await expect(page.getByTestId('reference')).toHaveText(sql(`SELECT case_ref FROM image WHERE id = '${image}'`))
    await page.getByRole('button', { name: /Effacer/ }).click()
    await page.getByLabel(/Copie DICOM/).setInputFiles(fichier(original))
    await page.getByRole('button', { name: /Extraire/ }).click()
    await expect(page.getByText('Ressource introuvable.')).toBeVisible()
    expect(sql(`SELECT string_agg(a.type, ',' ORDER BY a.seq) FROM audit_log a JOIN image i ON i.tenant_id = a.tenant_id
      WHERE i.id = '${image}' AND a.type LIKE 'EXTRACTION%'`)).toBe('EXTRACTION_PERFORMED,EXTRACTION_DENIED')
  })

  test('préparation : image de 36 millions de pixels importée, validée et émise, pour la charge', async ({ page, context }) => {
    test.setTimeout(120_000)
    // Compte réservé aux scénarios de charge : ses opérations ne prennent pas la limite par minute de e2e-premier.
    await submit(page, { login: 'e2e-charge', totp: totp(account('e2e-charge').totpSecret, currentStep()) })
    await expectSession(page)
    const headers = await session(page, context)
    const importee = await importer(headers, Buffer.from(dicomSynthetique(6000, 6000).buffer))
    expect(importee.etat).toBe('roni_proposee')
    expect((await post(headers, `/images/${importee.id}/decision-roni`, { decision: 'valider', aucunTexteIncruste: true })).status).toBe(200)
    // Une copie émise est nécessaire : sans elle, l'analyse n'a aucun destinataire à comparer et répond « impossible » sans calcul.
    const destinataire = (JSON.parse((await direct('GET', '/destinataires?flux=clinique', headers)).body.toString('utf8')) as { id: string }[])[0]!.id
    const demande = await post(headers, '/emissions', { imageId: importee.id, destinataireId: destinataire, modeDegradeAccepte: false })
    expect(demande.status).toBe(202)
    const emission = (JSON.parse(demande.body.toString('utf8')) as { id: string }).id
    const etat = async () => (JSON.parse((await direct('GET', `/emissions/${emission}`, headers)).body.toString('utf8')) as { etat: string }).etat
    await expect.poll(etat, { timeout: 60_000, intervals: [1000] }).toBe('emise')
    grande = importee.id
  })

  test('P4 : vérification et analyse par le responsable sécurité', async ({ page, context }) => {
    test.setTimeout(120_000)
    await submit(page, { login: 'e2e-securite', recovery: account('e2e-securite').recoveryCodes[0]! })
    await expectSession(page)
    await nav(page, 'Vérification')
    await verifier(page, copie)
    await expect(page.getByTestId('verdict-code')).toHaveText('conforme')
    await expect(page.getByTestId('motif-code')).toHaveText('preuve_valide')
    const alteree = Buffer.from(copie)
    const centre = copie.length - 2 * LIGNES * COLONNES + 2 * ((LIGNES / 2) * COLONNES + COLONNES / 2)
    alteree[centre] = alteree[centre]! ^ 1
    await verifier(page, alteree)
    await expect(page.getByTestId('motif-code')).toHaveText('roi_modifiee')
    await verifier(page, original)
    await expect(page.getByTestId('verdict-code')).toHaveText('non_conforme')
    await expect(page.getByTestId('motif-code')).toHaveText('(absent)')

    await nav(page, 'Analyse de copie')
    await page.getByLabel('Identifiant de l’image d’origine').fill(image)
    const analyser = async (buffer: Buffer) => {
      await page.getByLabel('Copie suspecte (DICOM)').setInputFiles(fichier(buffer))
      await page.getByRole('button', { name: 'Analyser' }).click()
    }
    const analyse = page.waitForRequest((r) => r.url().includes('/api/analyses?') && r.method() === 'POST')
    await analyser(alteree)
    await expect(page.getByTestId('rapport')).toContainText('Laboratoire E2E')
    await expect(page.getByTestId('rapport')).toContainText('Ce rapport n’est pas une preuve.')
    await analyser(original)
    await expect(page.getByTestId('attribution-incertaine')).toBeVisible()

    // Charge : trois analyses de 36 millions de pixels ensemble, dans les trois places des envois.
    const headers = await session(page, context, (await (await analyse).allHeaders())['authorization'])
    const debut = performance.now()
    const reponses = await Promise.all(
      Array.from({ length: 3 }, () =>
        envoyer(headers, `/analyses?imageId=${grande}`, Buffer.from(dicomSynthetique(6000, 6000).buffer))),
    )
    expect(reponses.map((r) => r.status)).toEqual([202, 202, 202])
    for (const r of reponses) expect((JSON.parse(r.body.toString('utf8')) as { resultat: string }).resultat).toBe('incertain')
    process.stdout.write(`charge : trois analyses de 72 Mo en ${Math.round(performance.now() - debut)} ms\n`)
  })

  test('SEC08 : trois vérifications ensemble d’une copie de 36 millions de pixels → conformes, serveur debout', async ({ page, context }) => {
    test.setTimeout(120_000)
    await submit(page, { login: 'e2e-specialiste', etab: ETAB_2, recovery: account('e2e-specialiste').recoveryCodes[0]! })
    await expectSession(page)
    const headers = await session(page, context, await bearerFrom(page, 'Boîte de réception', '/reception'))
    const id = sql(`SELECT e.id FROM emission e JOIN image i ON i.id = e.image_id WHERE i.pixel_rows = 6000 LIMIT 1`)
    const recue = await direct('GET', `/reception/${id}/copie`, headers)
    expect(recue.status).toBe(200)
    const debut = performance.now()
    const reponses = await Promise.all(Array.from({ length: 3 }, () => envoyer(headers, '/verifications', recue.body)))
    expect(reponses.map((r) => r.status)).toEqual([202, 202, 202])
    for (const r of reponses) expect((JSON.parse(r.body.toString('utf8')) as { verdict: string }).verdict).toBe('conforme')
    process.stdout.write(`charge : trois vérifications de 72 Mo en ${Math.round(performance.now() - debut)} ms\n`)
  })
})
