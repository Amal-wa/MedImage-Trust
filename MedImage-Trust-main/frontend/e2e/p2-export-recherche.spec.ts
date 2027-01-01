import { expect, test } from '@playwright/test'
import { login, logout, nav } from './fixtures'

/** P2 : export de recherche (CU04, CU14, CU11, CU15). SEC-M05 : attestation obligatoire. */
test('P2 export de recherche : attestation obligatoire, export, réception par le chercheur', { tag: '@NF03' }, async ({ page }) => {
  await login(page, 'clinicien')
  await nav(page, 'Export de recherche')
  const radio = page.getByLabel('Image').locator('option', { hasText: /^DX 2048 × 2048, importée le / })
  await page.getByLabel('Image').selectOption((await radio.getAttribute('value')) ?? '')
  await page.getByLabel('Laboratoire').selectOption({ index: 1 })
  await page.getByLabel('Protocole').selectOption({ index: 1 })
  await expect(page.getByText('Aperçu non diagnostique')).toBeVisible()
  const submit = page.getByRole('button', { name: 'Exporter vers le laboratoire' })
  await expect(submit).toBeDisabled()
  await page.getByLabel(/aucun identifiant n’est incrusté/).check()
  await submit.click()
  await expect(page.getByTestId('emission-result')).toContainText('Émise')
  await logout(page)

  await login(page, 'chercheur')
  await nav(page, 'Boîte de réception')
  await page.getByRole('link', { name: 'Consulter' }).first().click()
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Télécharger la copie DICOM régénérée' }).click()
  expect((await download).suggestedFilename()).toMatch(/\.dcm$/)
})
