import { expect, test } from './observation'
import { bearerFrom, post, session } from './api'
import { account, expectSession, sql, submit } from './comptes'

/**
 * Qualification d'une alerte contre le vrai serveur. Après surveillance-iam.spec.ts, qui fait la première connexion de ce compte
 * et lève des alertes ; avant zz-contrat-iam.spec.ts, qui exige que chaque opération du contrat ait réussi une fois.
 */
test('BF10 : alerte qualifiée à l’écran, enregistrée hors du journal', async ({ page, context }) => {
  const tenant = account('e2e-securite').tenant
  await submit(page, { login: 'e2e-securite', recovery: account('e2e-securite').recoveryCodes[5]! })
  await expectSession(page)
  const headers = await session(page, context, await bearerFrom(page, 'Alertes', '/alertes'))
  const alerte = sql(`SELECT max(seq) FROM audit_log WHERE tenant_id = '${tenant}' AND type = 'ALERT_RAISED'`)
  await page.getByRole('button', { name: `Qualifier l’alerte n° ${alerte}`, exact: true }).click()
  await page.getByLabel('Statut (obligatoire)').selectOption('examinee')
  await page.getByLabel('Commentaire (facultatif)').fill('Essai du banc')
  await page.getByRole('button', { name: 'Enregistrer la qualification' }).click()
  await expect(page.getByTestId('annonce')).toHaveText(`Alerte n° ${alerte} qualifiée : Examinée.`)
  expect(sql(`SELECT statut || ' ' || commentaire FROM alerte_qualification WHERE tid = '${tenant}' AND alerte_seq = ${alerte}`))
    .toBe('examinee Essai du banc')

  expect((await post(headers, `/alertes/${alerte}/qualification`, { statut: 'faux_positive' })).status).toBe(201)
  expect((await post(headers, `/alertes/${alerte}/qualification`, { statut: 'aucun' })).status).toBe(400)
  expect((await post(headers, '/alertes/999999999/qualification', { statut: 'examinee' })).status).toBe(404)
})
