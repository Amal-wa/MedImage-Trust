import { expect, test } from '@playwright/test'
import { login, logout, nav, PASSWORD, TENANT, TOTP } from './fixtures'

const CODE = /[A-HJKMNP-Z2-9]{4}(-[A-HJKMNP-Z2-9]{4}){3}/

test('P6 compte : créé par l’administrateur, activé par son titulaire, mot de passe oublié, puis désactivé (CU09, SEC10)', async ({ page }) => {
  // Identifiant neuf à chaque essai : le simulateur garde les comptes d'un essai à l'autre.
  const identifiant = `p6-${Date.now().toString(36)}`
  const phrase = 'Une phrase synthetique 2026'
  const autrePhrase = 'Une autre phrase synthetique'

  await login(page, 'admin')
  await nav(page, 'Administration')
  await page.getByLabel('Identifiant').fill(identifiant)
  const form = page.getByRole('form', { name: 'Créer un compte' })
  await form.getByRole('checkbox', { name: 'Clinicien' }).check()
  await form.getByRole('checkbox', { name: 'Administrateur' }).check()
  await page.getByRole('button', { name: 'Créer le compte' }).click()
  await expect(page.getByText('Un administrateur ne peut avoir aucun autre rôle.')).toBeVisible()
  await form.getByRole('checkbox', { name: 'Administrateur' }).uncheck()
  await page.getByLabel('Unité (facultatif)').fill('Radio-2')
  await page.getByRole('button', { name: 'Créer le compte' }).click()
  const lireCode = async () => (await page.getByTestId('code-activation').getByText(CODE).innerText()).trim()
  const ligne = page.getByRole('row', { name: identifiant })
  const code = await lireCode()
  await expect(ligne).toContainText('à activer')
  await expect(ligne).toContainText('Radio-2')
  await logout(page)

  const activer = async (remis: string, motDePasse: string) => {
    await page.getByRole('link', { name: 'J’ai un code d’activation' }).click()
    // Comme dans nav() : juste après le clic, l'écran de connexion est encore là, avec un champ « Identifiant » lui aussi.
    await expect(page.getByRole('heading', { level: 1, name: 'Activer mon compte', exact: true })).toBeVisible()
    await page.getByLabel('Établissement').selectOption({ label: TENANT.clinicien! })
    await page.getByLabel('Identifiant').fill(identifiant)
    await page.getByLabel('Code d’activation').fill(remis)
    // QR code dessiné dans la page, sous la CSP réelle : aucune requête après celle qui donne la clé.
    const appels: string[] = []
    page.on('request', (r) => appels.push(new URL(r.url()).pathname))
    await page.getByRole('button', { name: 'Continuer' }).click()
    await expect(page.getByTestId('qr-totp')).toBeVisible()
    await expect(page.getByTestId('secret-totp')).toBeVisible()
    expect(new Set(appels)).toEqual(new Set(['/activation/debut']))
    page.removeAllListeners('request')
    await page.getByLabel('Code TOTP (6 chiffres)').fill(TOTP)
    await page.getByLabel('Nouveau mot de passe').fill(motDePasse)
    await page.getByLabel('Confirmer le mot de passe').fill(motDePasse)
    await page.getByRole('button', { name: 'Activer le compte' }).click()
    await expect(page.getByTestId('codes-secours').getByRole('listitem')).toHaveCount(10)
    await page.getByRole('link', { name: 'J’ai noté mes codes, me connecter' }).click()
  }
  await activer(code, phrase)

  const connecter = async (motDePasse: string) => {
    await page.getByLabel('Établissement').selectOption({ label: TENANT.clinicien! })
    await page.getByLabel('Identifiant').fill(identifiant)
    await page.getByLabel('Mot de passe').fill(motDePasse)
    await page.getByLabel('Code TOTP (6 chiffres)').fill(TOTP)
    await page.getByRole('button', { name: 'Se connecter' }).click()
  }
  await connecter(PASSWORD)
  await expect(page.getByText('Identification refusée. Vérifiez vos informations et réessayez.')).toBeVisible()
  await connecter(phrase)
  await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toBeVisible()
  await logout(page)

  await login(page, 'admin')
  await nav(page, 'Administration')
  await ligne.getByRole('button', { name: 'Mot de passe oublié' }).click()
  await ligne.getByRole('button', { name: 'Confirmer et émettre un code' }).click()
  const second = await lireCode()
  await expect(ligne).toContainText('à activer')
  await logout(page)
  await activer(second, autrePhrase)
  await connecter(phrase)
  await expect(page.getByText('Identification refusée. Vérifiez vos informations et réessayez.')).toBeVisible()
  await connecter(autrePhrase)
  await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toBeVisible()
  await logout(page)

  await login(page, 'admin')
  await nav(page, 'Administration')
  await ligne.getByRole('button', { name: 'Modifier' }).click()
  await page.getByRole('checkbox', { name: 'actif', exact: true }).uncheck()
  await page.getByRole('button', { name: 'Enregistrer' }).first().click()
  await expect(ligne).toContainText('désactivé')
  await logout(page)
  await connecter(autrePhrase)
  await expect(page.getByText('Identification refusée. Vérifiez vos informations et réessayez.')).toBeVisible()
})
