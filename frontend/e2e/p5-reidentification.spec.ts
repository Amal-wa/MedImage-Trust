import { expect, test } from '@playwright/test'
import { dicom, login, nav, PASSWORD, TOTP } from './fixtures'

/** P5 : réidentification autorisée (CU05). SEC02 : nouvelle authentification si la dernière a plus de 5 min. */
test('P5 réidentification : ré-authentification puis référence affichée', { tag: '@NF03' }, async ({ page }) => {
  await login(page, 'clinicien.ancien')
  await nav(page, 'Extraction du lien')
  await page.getByLabel(/Copie DICOM/).setInputFiles(dicom())
  await page.getByRole('button', { name: /Extraire/ }).click()
  const dialog = page.getByRole('dialog', { name: 'Confirmez votre identité' })
  await expect(dialog).toBeVisible()
  await dialog.getByLabel('Mot de passe').fill(PASSWORD)
  await dialog.getByLabel('Code TOTP').fill(TOTP)
  await dialog.getByRole('button', { name: 'Confirmer' }).click()
  await expect(page.getByTestId('reference')).toHaveText('DOSSIER-SYN-0042')
  await page.getByRole('button', { name: /Effacer/ }).click()
  await expect(page.getByTestId('reference')).toHaveCount(0)
})

test('P5 copie sans jeton : traitée comme introuvable', async ({ page }) => {
  await login(page, 'clinicien')
  await nav(page, 'Extraction du lien')
  await page.getByLabel(/Copie DICOM/).setInputFiles(dicom('SYNTHETIQUE sans-jeton'))
  await page.getByRole('button', { name: /Extraire/ }).click()
  await expect(page.getByText('Ressource introuvable.')).toBeVisible()
})
