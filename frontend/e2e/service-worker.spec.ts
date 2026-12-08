import { expect, test } from '@playwright/test'

/** Build de production (sans mocks) : le service worker précache l'app shell seul. */
test('T-SEC04 service worker : précache sans image ni réponse d’API ; hors ligne, aucune donnée', async ({ page, context }) => {
  await page.goto('/connexion')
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
})
