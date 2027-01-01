import { expect, test } from '@playwright/test'
import { dicom, login, logout, nav } from './fixtures'

/** P1 : transmission clinique (CU01, CU02, CU16, CU03, CU11, CU15, CU06). */
test('P1 transmission clinique : import, RONI, émission, consultation, téléchargement, vérification', { tag: '@NF03' }, async ({ page }) => {
  await login(page, 'clinicien')
  await nav(page, 'Import')
  await page.getByLabel('Fichier DICOM à importer').setInputFiles(dicom())
  await page.getByRole('button', { name: 'Importer', exact: true }).click()
  // SEC-F03 : SHA-256 client et serveur affichés et concordants.
  await expect(page.getByTestId('sha-serveur')).toHaveText(await page.getByTestId('sha-client').innerText())
  const image = await page.getByTestId('image-id').innerText()
  await expect(page.getByTestId('reference-dossier')).toHaveText(/^[A-Za-z0-9._:-]{1,64}$/)
  await page.getByRole('link', { name: 'Examiner et valider la RONI proposée' }).click()
  await expect(page.getByText('Aperçu non diagnostique')).toBeVisible()
  await expect(page.getByTestId('roni-overlay')).toBeVisible()
  // SEC-M02 : validation impossible sans attester l'absence de texte incrusté.
  await expect(page.getByRole('button', { name: 'Valider la RONI' })).toBeDisabled()
  await page.getByLabel(/aucun texte n’est incrusté/).check()
  await page.getByRole('button', { name: 'Valider la RONI' }).click()
  await expect(page.getByText('RONI validée : l’image est marquable.')).toBeVisible()

  await nav(page, 'Images et RONI')
  await page.getByRole('row', { name: image }).getByRole('link', { name: 'Émettre' }).click()
  await page.getByLabel('Destinataire (spécialiste)').selectOption({ index: 1 })
  await expect(page.getByTestId('avertissement-degrade')).toHaveCount(0)
  await page.getByRole('button', { name: 'Émettre la copie' }).click()
  await expect(page.getByTestId('emission-result')).toContainText('Émise')
  await logout(page)

  await login(page, 'specialiste')
  await nav(page, 'Boîte de réception')
  await page.getByRole('link', { name: 'Consulter' }).first().click()
  await expect(page.getByText('Aperçu non diagnostique')).toBeVisible()
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Télécharger la copie DICOM régénérée' }).click()
  const file = await download
  expect(file.suggestedFilename()).toMatch(/^copie-.*\.dcm$/)
  const path = await file.path()

  await nav(page, 'Vérification')
  await page.getByLabel('Copie DICOM à vérifier').setInputFiles(path)
  await page.getByRole('button', { name: 'Vérifier', exact: true }).click()
  await expect(page.getByTestId('verdict-code')).toHaveText('conforme')
  await expect(page.getByTestId('motif-code')).toHaveText('preuve_valide')
})
