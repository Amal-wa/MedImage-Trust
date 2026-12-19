import { expect, test } from '@playwright/test'

/**
 * Build de production (sans mocks), servi avec la CSP de production (Trusted Types compris) : le service worker
 * s'enregistre par sa politique Trusted Types et précache l'app shell seul.
 */
test('T-SEC04 service worker : précache sans image ni réponse d’API ; hors ligne, aucune donnée', async ({ page, context }) => {
  const violations: string[] = []
  page.on('console', (m) => {
    if (/Trusted Type|Content Security Policy/i.test(m.text())) violations.push(m.text())
  })
  page.on('pageerror', (e) => violations.push(e.message))
  const res = await page.goto('/connexion')
  expect(res?.headers()['content-security-policy']).toContain("require-trusted-types-for 'script'")
  await page.evaluate(async () => {
    await navigator.serviceWorker.ready
  })
  await expect
    .poll(async () => page.evaluate(async () => (await caches.keys()).some((k) => k.startsWith('workbox-precache'))))
    .toBe(true)
  const cached = await page.evaluate(async () => {
    const out: string[] = []
    for (const n of await caches.keys()) for (const r of await (await caches.open(n)).keys()) out.push(new URL(r.url).pathname)
    return out
  })
  expect(cached.length).toBeGreaterThan(0)
  for (const p of cached) expect(p).toMatch(/\.(js|css|html|webmanifest)$|^\/$/)
  expect(cached.filter((p) => /\/api\/|\.(png|jpe?g|svg|dcm)$/.test(p))).toEqual([])

  // Hors ligne : l'app shell s'affiche, aucune donnée métier n'est disponible.
  await context.setOffline(true)
  await page.reload()
  await expect(page.getByRole('heading', { name: /Connexion/ })).toBeVisible()
  await context.setOffline(false)
  expect(violations).toEqual([])
})

test('F-L8 build de production : aucun établissement synthétique ; liste lue sur /etablissements.json', async ({ page }) => {
  const asked: string[] = []
  await page.route('**/etablissements.json', async (route) => {
    asked.push(new URL(route.request().url()).pathname)
    await route.fulfill({
      contentType: 'application/json',
      body: JSON.stringify([{ id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', libelle: 'Établissement fourni au déploiement' }]),
    })
  })
  await page.goto('/connexion')
  await expect(page.getByLabel('Établissement')).toContainText('Établissement fourni au déploiement')
  await expect(page.getByLabel('Établissement')).not.toContainText('synthétique')
  expect(asked).toEqual(['/etablissements.json'])
})

test('F-L8 build de production : liste absente → message, bouton de connexion inactif', async ({ page }) => {
  await page.route('**/etablissements.json', (route) => route.fulfill({ status: 404, body: '' }))
  await page.goto('/connexion')
  await expect(page.getByText('La liste des établissements est indisponible. Réessayez plus tard.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Se connecter' })).toBeDisabled()
})
