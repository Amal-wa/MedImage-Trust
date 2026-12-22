import { expect, test } from '@playwright/test'
import { login, nav } from './fixtures'

test('T-SEC-W01 en-têtes servis : CSP stricte, nosniff, no-referrer, frame-ancestors none', async ({ page }) => {
  const res = await page.goto('/connexion')
  const h = res?.headers() ?? {}
  expect(h['content-security-policy']).toContain("default-src 'self'")
  expect(h['content-security-policy']).toContain("frame-ancestors 'none'")
  expect(h['content-security-policy']).not.toContain('unsafe-inline')
  expect(h['content-security-policy']).toContain("require-trusted-types-for 'script'")
  expect(h['x-content-type-options']).toBe('nosniff')
  expect(h['referrer-policy']).toBe('no-referrer')
  expect(h['cross-origin-resource-policy']).toBe('same-origin')
  expect(h['cross-origin-opener-policy']).toBe('same-origin')
})

test('T-SEC-W01 Trusted Types : parcours complet sans violation, sans erreur de console ni exception', async ({ page }) => {
  const errors: string[] = []
  const failed: string[] = []
  page.on('console', (m) => {
    // Les réponses HTTP en erreur sont contrôlées à part (failed), avec leur chemin.
    if (/^Failed to load resource/.test(m.text())) return
    if (m.type() === 'error' || /Trusted Type|Content Security Policy/i.test(m.text())) errors.push(m.text())
  })
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('response', (r) => {
    if (r.status() >= 400) failed.push(`${r.request().method()} ${new URL(r.url()).pathname} ${r.status()}`)
  })
  await login(page, 'clinicien')
  await nav(page, 'Images et RONI')
  await expect(page.getByTestId('image-id').first()).toBeVisible()
  await nav(page, 'Import')
  await nav(page, 'Émission clinique')
  await page.getByRole('button', { name: 'Se déconnecter' }).click()
  await expect(page.getByRole('heading', { name: /Connexion/ })).toBeVisible()
  expect(errors).toEqual([])
  // Seul refus attendu : la reprise de session au premier chargement, sans cookie de rafraîchissement.
  expect(failed).toEqual(['POST /oauth/token 400'])
})

test('T-SEC-W01 T-SEC-D02 texte hostile d’un autre établissement affiché en texte, aucun script exécuté, aucune violation CSP', async ({ page }) => {
  const dialogs: string[] = []
  const violations: string[] = []
  page.on('dialog', (d) => {
    dialogs.push(d.message())
    void d.dismiss()
  })
  page.on('console', (m) => {
    if (/Content Security Policy|Trusted Type/i.test(m.text())) violations.push(m.text())
  })
  await login(page, 'specialiste')
  await nav(page, 'Boîte de réception')
  await expect(page.getByTestId('emetteur').filter({ hasText: '<script>alert(1)</script>' })).toBeVisible()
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
