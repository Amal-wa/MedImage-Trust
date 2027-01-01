import { expect, test } from './observation'
import { nav } from '../e2e/fixtures'
import { API, bearer, bearerFrom, call, dicomSynthetique, direct, importer, post, session } from './api'
import { ETAB_2, account, currentStep, expectSession, sql, submit, totp } from './comptes'

/**
 * Journal, alertes, réglages, registre des clés et version des rôles contre le vrai serveur (phase 4b). Avant
 * verification-iam.spec.ts, qui exporte et vérifie donc avec la clé renouvelée ici.
 */
test.describe.serial('Surveillance contre le vrai serveur', () => {
  const tenant = () => account('e2e-securite').tenant

  test('CU17 : le responsable sécurité renouvelle la clé ; aucune clé n’est envoyée', async ({ page, context }) => {
    // Première connexion de ce compte : TOTP obligatoire, un code de secours serait refusé.
    await submit(page, { login: 'e2e-securite', totp: totp(account('e2e-securite').totpSecret, currentStep()) })
    await expectSession(page)
    const token = await bearerFrom(page, 'Clés', '/cles')
    const ancien = sql(`SELECT kid FROM kek_key WHERE tenant_id = '${tenant()}' AND status = 'active'`)
    const ligne = page.getByRole('row').filter({ hasText: 'Signature de la preuve W' }).filter({ hasText: 'active' })
    await expect(ligne).toContainText(ancien)
    await ligne.getByRole('button', { name: 'Renouveler' }).click()
    const envoi = page.waitForRequest((r) => r.url() === `${API}/cles/${ancien}/renouvellement` && r.method() === 'POST')
    await page.getByRole('button', { name: 'Confirmer le renouvellement' }).click()
    expect((await envoi).postData()).toBeNull()
    await expect(page.getByText(/nouvel export hors ligne/)).toBeVisible()
    const nouveau = sql(`SELECT kid FROM kek_key WHERE tenant_id = '${tenant()}' AND status = 'active'`)
    expect(Number(nouveau)).toBeGreaterThan(Number(ancien))

    const headers = await session(page, context, token)
    expect((await post(headers, '/cles', {})).status).toBe(409)
    expect((await post(headers, `/cles/${ancien}/renouvellement`, {})).status).toBe(409)
    expect((await post(headers, '/cles/65535/revocation', { motif: 'autre' })).status).toBe(404)
    expect((await post(headers, `/cles/${ancien}/revocation`, { motif: 'autre', revoqueeLe: '2020-01-01T00:00:00Z' })).status).toBe(400)

    // Clé active révoquée : plus aucune clé active, puis une nouvelle, au numéro plus grand.
    expect((await post(headers, `/cles/${nouveau}/revocation`, { motif: 'autre' })).status).toBe(200)
    expect((await post(headers, `/cles/${nouveau}/revocation`, { motif: 'autre' })).status).toBe(409)
    expect(sql(`SELECT count(*) FROM kek_key WHERE tenant_id = '${tenant()}' AND status = 'active'`)).toBe('0')
    const creee = await direct('POST', '/cles', headers)
    expect(creee.status).toBe(201)
    const { kid } = JSON.parse(creee.body.toString('utf8')) as { kid: number }
    expect(kid).toBeGreaterThan(Number(nouveau))
    expect(sql(`SELECT kid FROM kek_key WHERE tenant_id = '${tenant()}' AND status = 'active'`)).toBe(String(kid))
  })

  test('L’import suivant utilise la nouvelle clé', async ({ page, context }) => {
    await submit(page, { login: 'e2e-securite', recovery: account('e2e-securite').recoveryCodes[1]! })
    await expectSession(page)
    const refus = await direct('GET', '/images', await session(page, context, await bearerFrom(page, 'Clés', '/cles')))
    expect(refus.status).toBe(404)
    await context.clearCookies()
    // Clinicien sans émission en cours : un code de secours neuf.
    await submit(page, { login: 'e2e-premier', recovery: account('e2e-premier').recoveryCodes[8]! })
    await expectSession(page)
    const { id } = await importer(await session(page, context), Buffer.from(dicomSynthetique(512, 512)))
    expect(sql(`SELECT i.kek_kid = k.kid FROM image i JOIN kek_key k ON k.tenant_id = i.tenant_id AND k.status = 'active' WHERE i.id = '${id}'`)).toBe('t')
  })

  test('CU10, SEC09 : journal lu par pages, chaîne intègre, curseur piégé refusé, alertes', async ({ page, context }) => {
    await submit(page, { login: 'e2e-securite', recovery: account('e2e-securite').recoveryCodes[2]! })
    await expectSession(page)
    const token = await bearerFrom(page, 'Journal', '/journal')
    await expect(page.getByRole('row')).toHaveCount(51)
    await page.getByRole('button', { name: 'Afficher plus d’événements' }).click()
    await expect(page.getByRole('row')).not.toHaveCount(51)
    await page.getByRole('button', { name: 'Vérifier l’intégrité de la chaîne' }).click()
    await expect(page.getByText('Chaîne intègre')).toBeVisible()
    expect(sql(`SELECT count(*) > 0 FROM audit_log WHERE tenant_id = '${tenant()}' AND type = 'CHAIN_ANCHORED' AND actor = 'system'`)).toBe('t')

    const headers = await session(page, context, token)
    for (const curseur of ['', '0', '-1', '1e3', '1%20OR%201=1', '99999999999999999999']) {
      expect((await direct('GET', `/journal?curseur=${curseur}`, headers)).status, curseur).toBe(400)
      expect((await direct('GET', `/alertes?curseur=${curseur}`, headers)).status, curseur).toBe(400)
    }
    await nav(page, 'Alertes')
    await page.getByLabel('Règle').selectOption('DEGRADED_EMISSION')
    await expect(page.getByRole('cell', { name: /DEGRADED_EMISSION/ }).first()).toBeVisible()
  })

  test('CU09 : réglage changé par l’administrateur, inscrit au journal avec l’alerte A5', async ({ page }) => {
    await submit(page, { login: 'e2e-admin', recovery: account('e2e-admin').recoveryCodes[0]! })
    await expectSession(page)
    await nav(page, 'Administration')
    const choix = page.getByLabel("Refuser les copies non marquées envoyées à l'établissement")
    await expect(choix).toHaveValue('non')
    await choix.selectOption('oui')
    await page.locator('form').filter({ has: choix }).getByRole('button', { name: 'Enregistrer' }).click()
    await expect.poll(() => sql(`SELECT reject_unmarked_copies FROM tenant_policy WHERE tenant_id = '${tenant()}'`)).toBe('t')
    expect(sql(`SELECT string_agg(type || ' ' || resource, ',' ORDER BY seq) FROM audit_log WHERE tenant_id = '${tenant()}'
      AND corr = (SELECT corr FROM audit_log WHERE tenant_id = '${tenant()}' AND resource = 'policy_reject_unmarked_copies_on')`))
      .toBe('ROLE_CHANGE policy_reject_unmarked_copies_on,ALERT_RAISED A5')
    await choix.selectOption('non')
    await page.locator('form').filter({ has: choix }).getByRole('button', { name: 'Enregistrer' }).click()
    await expect.poll(() => sql(`SELECT reject_unmarked_copies FROM tenant_policy WHERE tenant_id = '${tenant()}'`)).toBe('f')
  })

  test('Rôles changés : le jeton déjà émis est refusé dès la requête suivante ; la session, non fermée, reprend avec les nouveaux', async ({ page }) => {
    await submit(page, { login: 'e2e-specialiste', etab: ETAB_2, recovery: account('e2e-specialiste').recoveryCodes[1]! })
    await expectSession(page)
    const token = await bearer(page)
    expect((await call(page, token, '/images')).status).toBe(200)
    sql(`UPDATE account SET roles = ARRAY['specialiste', 'clinicien'] WHERE login = 'e2e-specialiste'`)
    try {
      expect((await call(page, token, '/images')).status).toBe(401)
      // Autre écran que celui affiché : il appelle le serveur, et le premier refus ramène la PWA à la connexion.
      await page.getByRole('navigation', { name: 'Navigation principale' }).getByRole('link', { name: 'Boîte de réception', exact: true }).click()
      await expect(page).toHaveURL(/\/connexion$/)
      // Rechargement : le cookie de rafraîchissement donne un jeton aux nouveaux rôles.
      await page.goto('/')
      await expectSession(page)
      await nav(page, 'Émission clinique')
    } finally {
      sql(`UPDATE account SET roles = ARRAY['specialiste'] WHERE login = 'e2e-specialiste'`)
    }
  })
})
