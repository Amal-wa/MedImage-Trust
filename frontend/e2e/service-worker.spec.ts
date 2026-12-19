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
  const origin = new URL(page.url()).origin
  const cached = await page.evaluate(async () => {
    const out: string[] = []
    for (const n of await caches.keys()) for (const r of await (await caches.open(n)).keys()) out.push(r.url)
    return out
  })
  // URL complète (origine comprise) : une réponse d'api.<domaine> ou d'iam.<domaine> en cache est aussi interdite.
  const isShell = (u: URL) =>
    u.origin === origin && (u.pathname === '/' || /^\/[A-Za-z0-9/_.-]*\.(?:js|css|html|webmanifest)$/.test(u.pathname))
  const isForbidden = (u: URL) =>
    u.origin !== origin || u.pathname.startsWith('/api/') || /\.(?:png|jpe?g|gif|webp|svg|dcm)$/i.test(u.pathname)
  // Le contrôle lui-même : il doit reconnaître une réponse d'API et une image.
  for (const bad of [`${origin}/api/images`, `${origin}/api/reception/1/apercu`, 'https://api.exemple.test/api/x',
    `${origin}/assets/apercu.PNG`, `${origin}/copie.dcm`]) {
    expect(isForbidden(new URL(bad)), bad).toBe(true)
    expect(isShell(new URL(bad)), bad).toBe(false)
  }
  expect(cached.length).toBeGreaterThan(0)
  for (const u of cached) expect(isShell(new URL(u)), u).toBe(true)
  expect(cached.filter((u) => isForbidden(new URL(u)))).toEqual([])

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
