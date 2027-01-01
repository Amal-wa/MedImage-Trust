import { expect, test, type Page } from '@playwright/test'
import { dicom, login, logout, nav, PASSWORD } from './fixtures'

/** Contenu de tous les stockages accessibles à la page (hors cookies HttpOnly, invisibles au script). */
async function dumpStorage(page: Page) {
  return page.evaluate(async () => {
    const ls = Object.fromEntries(Object.entries(localStorage))
    const ss = Object.fromEntries(Object.entries(sessionStorage))
    const idb = (await indexedDB.databases()).map((d) => d.name)
    const cacheNames = await caches.keys()
    const cached: string[] = []
    for (const n of cacheNames) for (const r of await (await caches.open(n)).keys()) cached.push(r.url)
    return { ls, ss, idb, cacheNames, cached, cookie: document.cookie }
  })
}

test('T-SEC04 T-SEC02 aucune donnée sensible dans le stockage du navigateur, pendant et après la session', async ({ page, context }) => {
  let token = ''
  page.on('response', async (r) => {
    if (r.url().endsWith('/oauth/token') && r.ok()) token = ((await r.json()) as { access_token: string }).access_token
  })
  await login(page, 'specialiste')
  await nav(page, 'Boîte de réception')
  await page.getByRole('link', { name: 'Consulter' }).first().click()
  await expect(page.getByText('Aperçu non diagnostique')).toBeVisible()
  await nav(page, 'Vérification')
  await page.getByLabel('Copie DICOM à vérifier').setInputFiles(dicom())
  await page.getByRole('button', { name: 'Vérifier', exact: true }).click()
  await expect(page.getByTestId('verdict-code')).toHaveText('conforme')

  expect(token).toMatch(/^v4\.public\./)
  const during = await dumpStorage(page)
  const all = JSON.stringify(during)
  expect(all).not.toContain(token)
  expect(all).not.toContain(PASSWORD)
  expect(during.ls).toEqual({})
  expect(during.ss).toEqual({}) // transit PKCE effacé après le retour
  expect(during.idb).toEqual([])
  expect(during.cached.filter((u) => /\/api\/|apercu|\.png|\.dcm/.test(u))).toEqual([])
  // Cookie de rafraîchissement HttpOnly : non lisible par le script.
  expect(during.cookie).toBe('')
  const cookies = await context.cookies()
  for (const c of cookies) expect(c.httpOnly, c.name).toBe(true)

  await logout(page)
  const after = await dumpStorage(page)
  expect(JSON.stringify(after)).not.toContain(token)
  expect(after.ls).toEqual({})
  expect(after.ss).toEqual({})
  expect((await context.cookies()).filter((c) => c.value !== '')).toEqual([])
})

test('T-SEC02 déconnexion puis retour arrière : aucune donnée affichée sans nouvelle connexion', async ({ page }) => {
  await login(page, 'clinicien')
  await nav(page, 'Images et RONI')
  await expect(page.getByTestId('image-id').first()).toBeVisible()
  await logout(page)
  await page.goBack()
  await expect(page.getByTestId('image-id')).toHaveCount(0)
  await page.reload()
  await expect(page.getByRole('heading', { name: /Connexion/ })).toBeVisible()
})
