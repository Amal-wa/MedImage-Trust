import { randomBytes } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { type Page } from '@playwright/test'
import { expect, test } from './observation'
import { nav } from '../e2e/fixtures'
import { account, currentStep, ETAB_1, expectRefused, expectSession, sql, submit, totp } from './comptes'

/**
 * Comptes de bout en bout contre le vrai iam : création par l'administrateur, activation par le titulaire, second facteur
 * réinitialisé, mot de passe oublié, désactivation. Un jeton déjà émis est refusé dès la requête suivante. Mots de passe et codes tirés pendant le test, jamais affichés.
 */
const IAM = 'https://iam.medimage.localhost'
const IMAGES = 'https://api.medimage.localhost/api/images'
/** Identifiant neuf à chaque lancement : le scénario peut être relancé sur le même banc. */
const CREE = `e2e-cree-${Date.now().toString(36)}`
const CODE = /[A-HJKMNP-Z2-9]{4}(-[A-HJKMNP-Z2-9]{4}){3}/
const WILDFLY = 'medimage-e2e-iam-wildfly-1'

async function administration(page: Page): Promise<string> {
  const sent = page.waitForRequest((r) => r.url() === `${IAM}/admin/comptes` && r.method() === 'GET')
  await nav(page, 'Administration')
  const token = (await (await sent).allHeaders())['authorization']!
  await expect(page.getByRole('row', { name: /e2e-premier/ })).toBeVisible()
  return token
}

/** Relit la liste : la session reprend par le cookie de rafraîchissement, sur le même écran. */
async function relire(page: Page): Promise<void> {
  await page.reload()
  await expect(page.getByRole('row', { name: /e2e-premier/ })).toBeVisible()
}

const ligne = (page: Page) => page.getByRole('row', { name: CREE })

async function lireCode(page: Page): Promise<string> {
  const code = (await page.getByTestId('code-activation').getByText(CODE).innerText()).trim()
  await page.getByRole('button', { name: 'J’ai remis le code' }).click()
  return code
}

/** Première étape ; rend le secret TOTP montré. */
async function commencer(page: Page, code: string): Promise<string> {
  await page.goto('/activation')
  await page.getByLabel('Établissement').selectOption({ label: ETAB_1 })
  await page.getByLabel('Identifiant').fill(CREE)
  await page.getByLabel('Code d’activation').fill(code)
  await page.getByRole('button', { name: 'Continuer' }).click()
  await expect(page.getByTestId('qr-totp')).toBeVisible()
  return (await page.getByTestId('secret-totp').innerText()).replace(/\s/g, '')
}

/** Ouvre un écran d'images et rend le jeton d'accès envoyé à api. */
async function jetonApi(page: Page): Promise<string> {
  const envoye = page.waitForRequest((r) => r.url().startsWith(IMAGES))
  await nav(page, 'Images et RONI')
  return (await (await envoye).allHeaders())['authorization']!
}

const statut = (page: Page, url: string, token: string): Promise<number> =>
  page.evaluate(
    async (r) => (await fetch(r.url, { headers: { Authorization: r.token }, credentials: 'include' })).status,
    { url, token },
  )

test.describe.serial('Comptes contre le vrai iam', () => {
  test.setTimeout(240_000)
  const motDePasse = randomBytes(18).toString('base64url')
  const autreMotDePasse = randomBytes(18).toString('base64url')
  const secrets: string[] = [motDePasse, autreMotDePasse]
  let codesSecours: string[] = []
  let dernierPas = 0

  test('créer, activer, se connecter : personne d’autre ne connaît le mot de passe', async ({ browser }) => {
    const admin = await browser.newPage()
    await submit(admin, { login: 'e2e-admin', totp: totp(account('e2e-admin').totpSecret, currentStep()) })
    await expectSession(admin)
    const jetonAdmin = await administration(admin)
    // SEC10 : l'administrateur n'atteint ni les images, ni une route d'images quelconque.
    expect(await statut(admin, IMAGES, jetonAdmin)).toBe(404)

    await admin.getByLabel('Identifiant').fill(CREE)
    await admin.getByRole('form', { name: 'Créer un compte' }).getByRole('checkbox', { name: 'Clinicien' }).check()
    await admin.getByLabel('Unité (facultatif)').fill('Radio-2')
    await admin.getByRole('button', { name: 'Créer le compte' }).click()
    const premier = await lireCode(admin)
    await expect(ligne(admin)).toContainText('à activer')
    // Code perdu avant l'activation : un nouveau, l'ancien est fermé.
    await ligne(admin).getByRole('button', { name: 'Nouveau code' }).click()
    const code = await lireCode(admin)
    expect(code === premier).toBe(false)
    secrets.push(...[premier, code].flatMap((c) => [c, c.replaceAll('-', '')]))
    await expect(ligne(admin)).toContainText('Radio-2')
    expect(sql(`SELECT password_phc IS NULL AND totp_secret_enc IS NULL FROM account WHERE login = '${CREE}'`)).toBe('t')
    expect(sql(`SELECT count(*) FROM account_activation v JOIN account a ON a.id = v.account_id
      WHERE a.login = '${CREE}' AND v.code_phc LIKE '$argon2id$%' AND v.closed_at IS NULL`)).toBe('1')

    const titulaire = await browser.newPage()
    const secret = await commencer(titulaire, code)
    secrets.push(secret)
    await expect(titulaire.getByLabel('Nouveau mot de passe')).toBeVisible()
    dernierPas = currentStep()
    // Trop court : refus précis, le code reste valable.
    await titulaire.getByLabel('Nouveau mot de passe').fill('trop court')
    await titulaire.getByLabel('Confirmer le mot de passe').fill('trop court')
    await titulaire.getByLabel('Code TOTP (6 chiffres)').fill(totp(secret, dernierPas))
    await titulaire.getByRole('button', { name: 'Activer le compte' }).click()
    await expect(titulaire.getByText('Mot de passe trop court : 12 caractères au moins.')).toBeVisible()
    dernierPas = currentStep()
    await titulaire.getByLabel('Nouveau mot de passe').fill(motDePasse)
    await titulaire.getByLabel('Confirmer le mot de passe').fill(motDePasse)
    await titulaire.getByLabel('Code TOTP (6 chiffres)').fill(totp(secret, dernierPas))
    await titulaire.getByRole('button', { name: 'Activer le compte' }).click()
    const items = titulaire.getByTestId('codes-secours').getByRole('listitem')
    await expect(items).toHaveCount(10)
    codesSecours = (await items.allInnerTexts()).map((t) => t.trim())
    secrets.push(...codesSecours)

    // Code déjà utilisé : refus générique.
    await titulaire.goto('/activation')
    await titulaire.getByLabel('Établissement').selectOption({ label: ETAB_1 })
    await titulaire.getByLabel('Identifiant').fill(CREE)
    await titulaire.getByLabel('Code d’activation').fill(code)
    await titulaire.getByRole('button', { name: 'Continuer' }).click()
    await expect(titulaire.getByText(/^Activation refusée/)).toBeVisible()

    await submit(titulaire, { login: CREE, password: motDePasse, recovery: codesSecours[0]! })
    await expectSession(titulaire)
    const jeton = await jetonApi(titulaire)
    expect(await statut(titulaire, `${IAM}/admin/comptes`, jeton)).toBe(404)

    // Second facteur réinitialisé : session du titulaire fermée, mot de passe actuel exigé.
    await relire(admin)
    await ligne(admin).getByRole('button', { name: 'Réinitialiser le second facteur' }).click()
    await admin.getByRole('button', { name: 'Confirmer la réinitialisation' }).click()
    const second = await lireCode(admin)
    secrets.push(second, second.replaceAll('-', ''))
    expect(await statut(titulaire, IMAGES, jeton)).toBe(401)
    await titulaire.reload()
    await expect(titulaire.getByRole('heading', { name: /Connexion/ })).toBeVisible()
    await submit(titulaire, { login: CREE, password: motDePasse, recovery: codesSecours[1]! })
    await expectRefused(titulaire)

    const nouveau = await commencer(titulaire, second)
    secrets.push(nouveau)
    await expect(titulaire.getByLabel('Mot de passe actuel')).toBeVisible()
    const pas = Math.max(currentStep(), dernierPas + 1)
    await titulaire.getByLabel('Mot de passe actuel').fill(motDePasse)
    await titulaire.getByLabel('Code TOTP (6 chiffres)').fill(totp(nouveau, pas))
    await titulaire.getByRole('button', { name: 'Activer le compte' }).click()
    await expect(items).toHaveCount(10)
    codesSecours = (await items.allInnerTexts()).map((t) => t.trim())
    secrets.push(...codesSecours)
    await submit(titulaire, { login: CREE, password: motDePasse, recovery: codesSecours[0]! })
    await expectSession(titulaire)

    // Mot de passe oublié : même compte ; jeton en cours refusé tout de suite, ancien mot de passe et anciens codes sans effet.
    const id = sql(`SELECT id FROM account WHERE login = '${CREE}'`)
    const enCours = await jetonApi(titulaire)
    expect(await statut(titulaire, IMAGES, enCours)).toBe(200)
    await relire(admin)
    await ligne(admin).getByRole('button', { name: 'Mot de passe oublié' }).click()
    await admin.getByRole('button', { name: 'Confirmer et émettre un code' }).click()
    const oubli = await lireCode(admin)
    secrets.push(oubli, oubli.replaceAll('-', ''))
    expect(await statut(titulaire, IMAGES, enCours)).toBe(401)
    expect(sql(`SELECT password_phc IS NULL AND totp_secret_enc IS NULL AND etab = 'Radio-2' FROM account WHERE id = '${id}'`)).toBe('t')
    await titulaire.reload()
    await expect(titulaire.getByRole('heading', { name: /Connexion/ })).toBeVisible()
    await submit(titulaire, { login: CREE, password: motDePasse, recovery: codesSecours[1]! })
    await expectRefused(titulaire)
    const dernier = await commencer(titulaire, oubli)
    secrets.push(dernier)
    // Un pas TOTP ne sert qu'une fois : attendre que le suivant soit admis.
    const pasSuivant = Math.max(currentStep(), pas + 1)
    await expect.poll(currentStep, { timeout: 65_000 }).toBeGreaterThanOrEqual(pasSuivant - 1)
    await titulaire.getByLabel('Nouveau mot de passe').fill(autreMotDePasse)
    await titulaire.getByLabel('Confirmer le mot de passe').fill(autreMotDePasse)
    await titulaire.getByLabel('Code TOTP (6 chiffres)').fill(totp(dernier, pasSuivant))
    await titulaire.getByRole('button', { name: 'Activer le compte' }).click()
    await expect(items).toHaveCount(10)
    codesSecours = (await items.allInnerTexts()).map((t) => t.trim())
    secrets.push(...codesSecours)
    await submit(titulaire, { login: CREE, password: autreMotDePasse, recovery: codesSecours[0]! })
    await expectSession(titulaire)

    // Désactivation : jeton émis, compte désactivé, requête suivante refusée ; session fermée, connexion refusée.
    const avant = await jetonApi(titulaire)
    expect(await statut(titulaire, IMAGES, avant)).toBe(200)
    await relire(admin)
    await ligne(admin).getByRole('button', { name: 'Modifier' }).click()
    await admin.getByRole('checkbox', { name: 'actif', exact: true }).uncheck()
    await admin.getByRole('button', { name: 'Enregistrer' }).first().click()
    await expect(ligne(admin)).toContainText('désactivé')
    expect(await statut(titulaire, IMAGES, avant)).toBe(401)
    expect(await statut(titulaire, `${IAM}/admin/comptes`, avant)).toBe(401)
    for (let i = 0; i < 2; i++) {
      await titulaire.reload()
      await expect(titulaire.getByRole('heading', { name: /Connexion/ })).toBeVisible()
    }
    // Le cookie d'un compte désactivé ou réinitialisé n'est pas un vol.
    expect(sql(`SELECT count(*) FROM audit_log WHERE actor = '${id}' AND resource ILIKE '%:refresh_reuse'`)).toBe('0')
    await submit(titulaire, { login: CREE, password: autreMotDePasse, recovery: codesSecours[1]! })
    await expectRefused(titulaire)
    await titulaire.close()
    await admin.close()
  })

  test('journal d’audit complet ; aucun secret dans le journal du serveur', () => {
    const id = sql(`SELECT id FROM account WHERE login = '${CREE}'`)
    const events = sql(`SELECT resource FROM audit_log WHERE type = 'ROLE_CHANGE' AND resource LIKE '%${id}%' ORDER BY seq`).split('\n')
    expect(events.map((r) => r.slice(r.lastIndexOf('.') + 1))).toEqual(['new', 'acl', 'cod', 'act', 'mfa', 'act', 'pwd', 'act', 'off'])
    // Administrateur et titulaire sur le même poste : une alerte à chaque activation, sans adresse.
    const alertes = sql(`SELECT resource FROM audit_log WHERE type = 'ALERT_RAISED' AND resource LIKE '%${id}%' ORDER BY seq`).split('\n')
    expect(alertes.filter((a) => a.startsWith('SAME_ORIGIN_ACTIVATION'))).toEqual(Array(3).fill(`SAME_ORIGIN_ACTIVATION:${id}.ip`))
    // Second facteur réinitialisé, mot de passe oublié : alerte A5. Création d'un compte ordinaire et désactivation : aucune.
    expect(alertes.filter((a) => !a.startsWith('SAME_ORIGIN_ACTIVATION'))).toEqual([`A5:${id}.mfa`, `A5:${id}.pwd`])
    const journal = execFileSync('docker', ['exec', WILDFLY, 'cat', '/opt/medimage/logs/console.log'], {
      encoding: 'utf8', maxBuffer: 256 * 1024 * 1024,
    })
    expect(journal.length).toBeGreaterThan(1000)
    // Comparaison sans montrer la valeur en cas d'échec.
    expect(secrets.map((s) => journal.includes(s))).toEqual(secrets.map(() => false))
  })
})
