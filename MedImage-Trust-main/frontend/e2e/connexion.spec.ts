import { expect, test } from '@playwright/test'
import { PASSWORD, TENANT, TOTP, login } from './fixtures'

/**
 * T-SEC02 connexion contre le mock aligné sur iam : mot de passe envoyé tel que saisi, en POST (jamais dans l'URL),
 * refus renvoyé par redirection avec error et state, message générique, transit PKCE effacé.
 */
test('T-SEC02 connexion réussie : mot de passe en POST tel que saisi, jamais dans une URL', async ({ page }) => {
  const posts: { url: string; body: string }[] = []
  const urls: string[] = []
  page.on('request', (r) => {
    urls.push(r.url())
    if (r.method() === 'POST' && new URL(r.url()).pathname === '/oauth/authorize') {
      posts.push({ url: r.url(), body: r.postData() ?? '' })
    }
  })
  await login(page, 'clinicien')
  expect(posts).toHaveLength(1)
  expect(new URLSearchParams(posts[0]!.body).get('password')).toBe(PASSWORD)
  expect(new URL(posts[0]!.url).search).toBe('')
  expect(urls.filter((u) => u.includes(encodeURIComponent(PASSWORD)) || u.includes(PASSWORD))).toEqual([])
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0)
})

test('T-SEC02 connexion échouée : refus générique, aucune session, transit PKCE effacé', async ({ page }) => {
  let back = ''
  page.on('response', (r) => {
    if (new URL(r.url()).pathname === '/oauth/authorize') back = r.headers()['location'] ?? ''
  })
  await page.goto('/connexion')
  await page.getByLabel('Établissement').selectOption({ label: TENANT.clinicien ?? '' })
  await page.getByLabel('Identifiant').fill('clinicien')
  await page.getByLabel('Mot de passe').fill('Mauvais-mot-de-passe-1')
  await page.getByLabel('Code TOTP (6 chiffres)').fill(TOTP)
  await page.getByRole('button', { name: 'Se connecter' }).click()
  await expect(page.getByText('Identification refusée. Vérifiez vos informations et réessayez.')).toBeVisible()
  await expect(page).toHaveURL(/\/connexion$/)
  const location = new URL(back)
  expect(location.pathname).toBe('/connexion/retour')
  expect(location.searchParams.get('error')).toBe('access_denied')
  expect(location.searchParams.get('state')).toMatch(/^[A-Za-z0-9_-]{16,128}$/)
  expect(location.searchParams.has('code')).toBe(false)
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0)
  await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toHaveCount(0)
})
