import { expect, test, type Page } from '@playwright/test'
import { dicom, login, nav } from './fixtures'

/** L'attestation n'est possible qu'une fois l'aperçu affiché. */
async function attester(page: Page) {
  await expect(page.getByAltText(/Aperçu de l’image à examiner/)).toBeVisible()
  await page.getByLabel(/aucun texte n’y est visible/).check()
}

/** P3 : image non marquable (CU02, CU03, CU04). SEC-D08, SEC-M04. */
test('P3 RM05 AC09 F09 non marquable : statut tel quel, émission clinique avertie, export de recherche désactivé', { tag: '@NF03' }, async ({ page }) => {
  await login(page, 'clinicien')
  await nav(page, 'Import')
  await page.getByLabel('Fichier DICOM à importer').setInputFiles(dicom('SYNTHETIQUE non-marquable'))
  await page.getByRole('button', { name: 'Importer', exact: true }).click()
  await expect(page.getByTestId('etat-image')).toHaveText('Non marquable')
  const image = await page.getByTestId('image-id').innerText()

  await nav(page, 'Images et RONI')
  await page.getByRole('row', { name: image }).getByRole('link', { name: 'RONI' }).click()
  await expect(page.getByTestId('non-marquable')).toBeVisible()
  await expect(page.getByRole('button', { name: /forcer|valider|marquer/i })).toHaveCount(0)

  await nav(page, 'Images et RONI')
  await page.getByRole('row', { name: image }).getByRole('link', { name: 'Émettre' }).click()
  await page.getByLabel('Destinataire (spécialiste)').selectOption({ index: 1 })
  await expect(page.getByTestId('avertissement-degrade')).toBeVisible()
  const submit = page.getByRole('button', { name: 'Émettre en mode dégradé' })
  await expect(submit).toBeDisabled()
  await page.getByLabel(/Je confirme l’émission en mode dégradé/).check()
  await expect(submit).toBeDisabled()
  await attester(page)
  await submit.click()
  await expect(page.getByTestId('emission-result')).toContainText('mode dégradé')

  await nav(page, 'Export de recherche')
  const imported = page.getByLabel('Image').locator('option', { hasText: image })
  await page.getByLabel('Image').selectOption((await imported.getAttribute('value')) ?? '')
  await page.getByLabel('Laboratoire').selectOption({ index: 1 })
  await page.getByLabel('Protocole').selectOption({ index: 1 })
  await expect(page.getByTestId('export-desactive')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Exporter vers le laboratoire' })).toBeDisabled()
})

test('P3 RM05 AC09 overlay et annotation : raison obligatoire, puis refus par le réglage de l’établissement', async ({ page }) => {
  await login(page, 'clinicien')
  await nav(page, 'Émission clinique')
  await page.getByLabel('Destinataire (spécialiste)').selectOption({ index: 1 })
  for (const libelle of [/^DX 600 × 800/, /^MG 480 × 640/]) {
    const image = page.getByLabel('Image').locator('option', { hasText: libelle })
    await page.getByLabel('Image').selectOption((await image.getAttribute('value')) ?? '')
    await page.getByLabel(/Je confirme l’émission en mode dégradé/).check()
    await expect(page.getByLabel(/aucun texte n’y est visible/)).toHaveCount(0)
    const submit = page.getByRole('button', { name: 'Émettre en mode dégradé' })
    await expect(submit).toBeDisabled()
    await page.getByLabel('Raison de l’émission').selectOption('urgence')
    await submit.click()
    await expect(page.getByText(/n’autorise pas la copie non marquée de cette image/)).toBeVisible()
    await expect(page.getByTestId('emission-result')).toHaveCount(0)
  }
})
