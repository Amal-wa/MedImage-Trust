import { expect, test } from '@playwright/test'
import { login, nav } from './fixtures'

test('T-SEC-W01 en-têtes servis : CSP stricte, nosniff, no-referrer, frame-ancestors none', async ({ page }) => {
  const res = await page.goto('/connexion')
  const h = res?.headers() ?? {}
  expect(h['content-security-policy']).toContain("default-src 'self'")
  expect(h['content-security-policy']).toContain("frame-ancestors 'none'")
  expect(h['content-security-policy']).not.toContain('unsafe-inline')
  expect(h['x-content-type-options']).toBe('nosniff')
  expect(h['referrer-policy']).toBe('no-referrer')
})

test('T-SEC-W01 T-SEC-D02 libellé DICOM hostile affiché en texte, aucun script exécuté, aucune violation CSP', async ({ page }) => {
  const dialogs: string[] = []
  const violations: string[] = []
  page.on('dialog', (d) => {
    dialogs.push(d.message())
    void d.dismiss()
  })
  page.on('console', (m) => {
    if (/Content Security Policy/i.test(m.text())) violations.push(m.text())
  })
  await login(page, 'clinicien')
  await nav(page, 'Images et RONI')
  await expect(page.getByTestId('libelle').filter({ hasText: '<script>alert(1)</script>' })).toBeVisible()
  expect(await page.locator('main script').count()).toBe(0)
  expect(dialogs).toEqual([])
  expect(violations).toEqual([])
})

test('T-SEC08 import saturé : délai Retry-After affiché', async ({ page }) => {
  await login(page, 'clinicien')
  await nav(page, 'Import')
  const b = Buffer.alloc(256)
  b.write('SYNTHETIQUE sature')
  await page.getByLabel('Fichier DICOM à importer').setInputFiles({ name: 's.dcm', mimeType: 'application/dicom', buffer: b })
  await page.getByRole('button', { name: 'Importer', exact: true }).click()
  await expect(page.getByTestId('retry-after')).toContainText('Réessayez dans')
})
