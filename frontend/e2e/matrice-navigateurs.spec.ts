import { expect, test, type Page } from '@playwright/test'
import { PASSWORD, TENANT, TOTP, login } from './fixtures'

/**
 * NF02 navigateurs récents, ordinateur et tablette. Lancé par les projets firefox, webkit et tablette (PW_MATRIX=1), et
 * par le projet mock (Chromium), comme tout fichier de e2e/ hors service worker. Aucun contrôle propre à Chromium ici :
 * CSP, Trusted Types et service worker restent dans csp.spec.ts et service-worker.spec.ts.
 */

/** Erreurs de console et exceptions de la page. Les réponses HTTP en erreur sont relevées à part, avec leur chemin. */
function surveiller(page: Page): { erreurs: string[]; echecs: string[] } {
  const erreurs: string[] = []
  const echecs: string[] = []
  page.on('console', (m) => {
    if (/^Failed to load resource/.test(m.text())) return
    if (m.type() === 'error') erreurs.push(m.text())
  })
  page.on('pageerror', (e) => erreurs.push(e.message))
  page.on('response', (r) => {
    if (r.status() >= 400) echecs.push(`${r.request().method()} ${new URL(r.url()).pathname} ${r.status()}`)
  })
  return { erreurs, echecs }
}

// Seul refus attendu : la reprise de session au premier chargement, sans cookie de rafraîchissement (voir csp.spec.ts).
const REFUS_ATTENDU = 'POST /oauth/token 400'

test("NF02 la page de connexion s'affiche et accepte une saisie", async ({ page }) => {
  const { erreurs, echecs } = surveiller(page)
  await page.goto('/connexion')
  await expect(page.getByRole('heading', { name: /Connexion/ })).toBeVisible()
  const etablissement = page.getByLabel('Établissement')
  const identifiant = page.getByLabel('Identifiant')
  const motDePasse = page.getByLabel('Mot de passe')
  const totp = page.getByLabel('Code TOTP (6 chiffres)')
  for (const champ of [etablissement, identifiant, motDePasse, totp]) {
    await expect(champ).toBeVisible()
    await expect(champ).toBeEditable()
  }
  const [choisi] = await etablissement.selectOption({ label: TENANT.clinicien ?? '' })
  await identifiant.fill('clinicien')
  await motDePasse.fill(PASSWORD)
  await totp.fill(TOTP)
  expect(choisi).toBeTruthy()
  await expect(etablissement).toHaveValue(choisi ?? '')
  await expect(identifiant).toHaveValue('clinicien')
  await expect(motDePasse).toHaveValue(PASSWORD)
  await expect(totp).toHaveValue(TOTP)
  await expect(page.getByRole('button', { name: 'Se connecter' })).toBeEnabled()
  expect(erreurs).toEqual([])
  expect(echecs.filter((e) => e !== REFUS_ATTENDU)).toEqual([])
})

test('NF02 connexion puis accueil en mock', async ({ page }) => {
  const { erreurs, echecs } = surveiller(page)
  await login(page, 'clinicien')
  await expect(page.getByRole('heading', { level: 1, name: 'Accueil', exact: true })).toBeVisible()
  expect(erreurs).toEqual([])
  expect(echecs.filter((e) => e !== REFUS_ATTENDU)).toEqual([])
})

test('NF02 tablette : aucun débordement horizontal après connexion', async ({ page }) => {
  await login(page, 'clinicien')
  await expect(page.getByRole('heading', { level: 1, name: 'Accueil', exact: true })).toBeVisible()
  const { largeurContenu, largeurFenetre } = await page.evaluate(() => ({
    largeurContenu: document.documentElement.scrollWidth,
    largeurFenetre: window.innerWidth,
  }))
  expect(largeurContenu).toBeLessThanOrEqual(largeurFenetre)
})
