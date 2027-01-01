import { expect, test } from '@playwright/test'
import { dicom, login, nav } from './fixtures'

/** Image marquable du mock (src/mocks/apiHandlers.ts, IDS.imgMarquable). */
const ORIGINE = '10000000-0000-4000-8000-000000000004'

/** P4 : fuite (CU08, CU10). SEC-D04 : rien n'est conclu sans seuil franchi. */
test('P4 fuite : rapport indicatif ou attribution impossible ; alertes et journal en lecture', { tag: '@NF03' }, async ({ page }) => {
  await login(page, 'securite')
  await nav(page, 'Analyse de copie')
  await expect(page.getByText('Résultat indicatif, pas une preuve')).toBeVisible()
  await page.getByLabel('Copie suspecte (DICOM)').setInputFiles(dicom('SYNTHETIQUE fuite'))
  await expect(page.getByRole('button', { name: 'Analyser' })).toBeDisabled()
  await page.getByLabel('Identifiant de l’image d’origine').fill(ORIGINE)
  await page.getByRole('button', { name: 'Analyser' }).click()
  await expect(page.getByTestId('rapport')).toContainText('Spécialiste B (synthétique)')
  await expect(page.getByTestId('rapport')).toContainText('Ce rapport n’est pas une preuve.')

  await page.getByLabel('Copie suspecte (DICOM)').setInputFiles(dicom('SYNTHETIQUE recadree'))
  await page.getByRole('button', { name: 'Analyser' }).click()
  await expect(page.getByTestId('attribution-incertaine')).toContainText('Attribution impossible ou incertaine')

  await nav(page, 'Alertes')
  await expect(page.getByRole('table')).toBeVisible()
  await nav(page, 'Journal')
  await expect(page.getByRole('table')).toBeVisible()
})
