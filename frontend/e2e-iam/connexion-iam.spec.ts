import { expect, test } from '@playwright/test'
import {
  ETAB_2, account, currentStep, expectRefused, expectSession, submit, totp, totpConfirmed, type Attempt,
} from './comptes'

/**
 * Connexion de bout en bout contre le vrai iam (banc scripts/ci/e2e-iam). Comptes créés par CreateAccount pendant le
 * lancement ; secrets TOTP et codes de secours lus dans E2E_IAM_SECRETS (hors du dépôt), jamais affichés.
 *
 * Ordre choisi pour rester sous le seuil de ralentissement d'iam (5 échecs par adresse et par compte ; une connexion
 * réussie remet le compteur de l'adresse à zéro) : au plus 4 échecs entre deux réussites.
 */
test.describe.serial('Connexion contre le vrai iam', () => {
  let premierStep = 0

  test('code de secours sur un compte en attente : refusé', async ({ page }) => {
    const a = account('e2e-attente')
    await submit(page, { login: 'e2e-attente', recovery: a.recoveryCodes[0]! })
    await expectRefused(page)
    expect(totpConfirmed('e2e-attente')).toBe('f')
  })

  test('première connexion d’un compte en attente avec un TOTP juste : réussie, totp_confirmed vrai', async ({ page }) => {
    expect(totpConfirmed('e2e-premier')).toBe('f')
    premierStep = currentStep()
    await submit(page, { login: 'e2e-premier', totp: totp(account('e2e-premier').totpSecret, premierStep) })
    await expectSession(page)
    expect(totpConfirmed('e2e-premier')).toBe('t')
  })

  test('connexion suivante avec un nouveau TOTP : réussie ; même code rejoué : refusé', async ({ browser }) => {
    // Pas suivant (fenêtre de ±1 pas d'iam) : plus récent que le dernier pas accepté, sans attendre 30 s.
    const code = totp(account('e2e-premier').totpSecret, premierStep + 1)
    const first = await browser.newPage()
    await submit(first, { login: 'e2e-premier', totp: code })
    await expectSession(first)
    await first.close()
    const replay = await browser.newPage()
    await submit(replay, { login: 'e2e-premier', totp: code })
    await expectRefused(replay)
    await replay.close()
  })

  test('code de secours sur un compte confirmé : réussi, puis refusé s’il est réutilisé', async ({ browser }) => {
    const code = account('e2e-premier').recoveryCodes[0]!
    const first = await browser.newPage()
    // Saisie libre (minuscules, espace) : la PWA envoie la forme canonique d'iam.
    await submit(first, { login: 'e2e-premier', recovery: code.toLowerCase().replace('-', ' ') })
    await expectSession(first)
    await first.close()
    const again = await browser.newPage()
    await submit(again, { login: 'e2e-premier', recovery: code })
    await expectRefused(again)
    await again.close()
  })

  test('mot de passe faux, TOTP faux, tenant faux, identifiant inconnu : même message générique', async ({ browser }) => {
    const g = account('e2e-generique')
    const good = totp(g.totpSecret, currentStep())
    const wrong = good === '000000' ? '111111' : '000000'
    const cases: Attempt[] = [
      { login: 'e2e-generique', password: `${g.password}-faux`, totp: good },
      { login: 'e2e-generique', totp: wrong },
      { login: 'e2e-generique', etab: ETAB_2, totp: good },
    ]
    const texts: string[] = []
    for (const c of cases) {
      const page = await browser.newPage()
      await submit(page, c)
      texts.push(await expectRefused(page))
      await page.close()
    }
    // Réussite (première connexion du compte) : remet à zéro le compteur de l'adresse avant le dernier cas.
    const ok = await browser.newPage()
    await submit(ok, { login: 'e2e-generique', totp: totp(g.totpSecret, currentStep()) })
    await expectSession(ok)
    await ok.close()
    const unknown = await browser.newPage()
    await submit(unknown, { login: 'e2e-inconnu', password: g.password, totp: good })
    texts.push(await expectRefused(unknown))
    await unknown.close()
    expect([...new Set(texts)]).toEqual([texts[0]])
  })

  test('déconnexion : cookie de rafraîchissement révoqué, un rechargement ne rétablit pas la session', async ({ page, context }) => {
    await submit(page, { login: 'e2e-premier', recovery: account('e2e-premier').recoveryCodes[1]! })
    await expectSession(page)
    const refresh = (await context.cookies('https://iam.medimage.localhost')).find((c) => c.name === '__Host-mit-refresh')
    expect(refresh).toBeDefined()
    // Un rechargement avant la déconnexion rétablit la session (rafraîchissement par le cookie).
    await page.reload()
    await expectSession(page)
    await page.getByRole('button', { name: 'Se déconnecter' }).click()
    await expect(page.getByRole('heading', { name: /Connexion/ })).toBeVisible()
    // Même en remettant l'ancien cookie, iam refuse : la famille est révoquée côté serveur.
    await context.addCookies([{ ...refresh!, expires: refresh!.expires }])
    await page.reload()
    await expect(page.getByRole('heading', { name: /Connexion/ })).toBeVisible()
    await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toHaveCount(0)
  })
})
