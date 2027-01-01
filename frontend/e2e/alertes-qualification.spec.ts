import { expect, test, type Page } from '@playwright/test'
import { login, nav } from './fixtures'

/** CU10, BF10 : qualification des alertes, hors du journal. Alertes 41 et 39 du mock (src/mocks/apiHandlers.ts). */

const ligne = (page: Page, id: string) =>
  page.getByRole('row').filter({ has: page.getByRole('button', { name: `Qualifier l’alerte n° ${id}`, exact: true }) })

/** Connexion en responsable sécurité, puis écran des alertes. */
async function ouvrirAlertes(page: Page): Promise<void> {
  await login(page, 'securite')
  await nav(page, 'Alertes')
  await expect(page.getByRole('table')).toBeVisible()
}

async function qualifier(page: Page, id: string, statut: string, commentaire = ''): Promise<void> {
  await page.getByRole('button', { name: `Qualifier l’alerte n° ${id}`, exact: true }).click()
  await page.getByLabel('Statut (obligatoire)').selectOption({ label: statut })
  await page.getByLabel('Commentaire (facultatif)').fill(commentaire)
  await page.getByRole('button', { name: 'Enregistrer la qualification' }).click()
  await expect(page.getByTestId('annonce')).toHaveText(`Alerte n° ${id} qualifiée : ${statut}.`)
}

test('BF10 le responsable sécurité qualifie une alerte ; le journal reste le même', async ({ page }) => {
  const erreurs: string[] = []
  page.on('pageerror', (e) => erreurs.push(e.message))
  await ouvrirAlertes(page)
  await expect(ligne(page, '41')).toContainText('Non qualifiée')
  await qualifier(page, '41', 'Faux positif', 'Essai <b>légitime</b>')
  await expect(ligne(page, '41')).toContainText('Faux positif')
  await expect(ligne(page, '41')).toContainText('Essai <b>légitime</b>')
  await expect(ligne(page, '39')).toContainText('Non qualifiée')

  await qualifier(page, '41', 'Enquête ouverte')
  await expect(ligne(page, '41')).toContainText('Enquête ouverte')
  await expect(ligne(page, '41')).not.toContainText('Faux positif')

  // Une ligne d'en-tête et les cinq événements du mock : qualifier n'en ajoute aucun.
  await nav(page, 'Journal')
  await expect(page.getByRole('row')).toHaveCount(6)
  expect(erreurs).toEqual([])
})

test('BF10 filtre des alertes par statut de qualification', async ({ page }) => {
  await ouvrirAlertes(page)
  await qualifier(page, '39', 'Examinée')
  const filtre = page.getByLabel('Qualification', { exact: true })
  await filtre.selectOption({ label: 'Examinée' })
  await expect(ligne(page, '41')).toHaveCount(0)
  await expect(ligne(page, '39')).toBeVisible()
  await filtre.selectOption({ label: 'Non qualifiées' })
  await expect(ligne(page, '39')).toHaveCount(0)
  await expect(ligne(page, '41')).toBeVisible()
  await filtre.selectOption({ label: 'Enquête ouverte' })
  await expect(page.getByText('Aucune alerte.')).toBeVisible()
  await filtre.selectOption({ label: 'Toutes' })
  await expect(page.getByRole('row')).toHaveCount(3)
})

test('BF10 message visible : les journaux ne peuvent pas être modifiés ; aucune suppression proposée', async ({ page }) => {
  await ouvrirAlertes(page)
  await expect(page.getByText('Les journaux ne peuvent pas être modifiés. Seules les qualifications sont enregistrées.')).toBeVisible()
  await expect(page.getByRole('button', { name: /supprimer|effacer|modifier/i })).toHaveCount(0)
})
