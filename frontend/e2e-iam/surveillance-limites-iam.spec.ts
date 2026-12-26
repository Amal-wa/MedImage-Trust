import { randomBytes, createHash } from 'node:crypto'
import { request } from 'node:https'
import { type Page } from '@playwright/test'
import { expect, test } from './observation'
import { nav } from '../e2e/fixtures'
import { dicomSynthetique, direct, envoyer, post, session } from './api'
import { account, expectSession, sql, submit } from './comptes'

/**
 * Alertes sur les comptes, limites par compte et quota d'import contre le vrai serveur : essais répétés, réussite après des
 * refus, requêtes simultanées. Un seul compte est visé, e2e-generique ; les pics d'usage du banc ne le comptent pas (run.sh).
 */
const CIBLE = 'e2e-generique'

/** Connexion refusée par iam, hors du navigateur : code, adresse de retour et durée. */
function essai(login: string): Promise<{ status: number; retour: string; ms: number }> {
  const corps = new URLSearchParams({
    response_type: 'code', client_id: 'medimage-pwa', redirect_uri: 'https://www.medimage.localhost/connexion/retour',
    state: 'etat-fixe-du-banc-0001', code_challenge: createHash('sha256').update('x'.repeat(43)).digest('base64url'), code_challenge_method: 'S256',
    tenant: account(CIBLE).tenant, username: login, password: randomBytes(18).toString('base64url'), totp: '000000',
  }).toString()
  const debut = performance.now()
  return new Promise((resolve, reject) => {
    const r = request({
      host: '127.0.0.1', port: 443, servername: 'iam.medimage.localhost', agent: false, method: 'POST', path: '/oauth/authorize',
      headers: { Host: 'iam.medimage.localhost', 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': String(corps.length) },
    }, (reponse) => {
      reponse.resume()
      reponse.on('end', () => resolve({ status: reponse.statusCode ?? 0, retour: reponse.headers.location ?? '', ms: performance.now() - debut }))
    })
    r.on('error', reject)
    r.end(corps)
  })
}

/** Comme si le temps avait passé : le ralentissement est levé, les compteurs d'alerte restent. */
function attendre(): void {
  sql(`DELETE FROM login_throttle; UPDATE account SET failed_count = 0, failure_window_start = NULL, lockout_level = 0, locked_until = NULL`)
}

const mediane = (v: number[]) => [...v].sort((a, b) => a - b)[Math.floor(v.length / 2)]!

/** Écran « Alertes » du responsable sécurité, une seule règle. */
async function alertes(page: Page, regle: string, recovery: number) {
  await submit(page, { login: 'e2e-securite', recovery: account('e2e-securite').recoveryCodes[recovery]! })
  await expectSession(page)
  await nav(page, 'Alertes')
  await page.getByLabel('Règle').selectOption(regle)
  return page.getByRole('row').filter({ hasText: id() })
}

const id = () => sql(`SELECT id FROM account WHERE login = '${CIBLE}'`)

test.describe.serial('Alertes et limites contre le vrai serveur', () => {
  test('essais répétés : compte connu ou inconnu, même réponse et même durée ; puis réussite : alerte la plus grave à l’écran', async ({ browser }) => {
    attendre()
    const connu: number[] = []
    const inconnu: number[] = []
    const retours = new Set<string>()
    for (let i = 0; i < 12; i++) {
      for (const [login, durees] of [[CIBLE, connu], ['e2e-fantome', inconnu]] as const) {
        const r = await essai(login)
        expect(r.status).toBe(303)
        retours.add(r.retour)
        durees.push(r.ms)
        attendre()
      }
    }
    expect([...retours]).toHaveLength(1)
    const rapport = mediane(connu) / mediane(inconnu)
    process.stdout.write(`refus de connexion : compte connu ${mediane(connu).toFixed(1)} ms, inconnu ${mediane(inconnu).toFixed(1)} ms (médianes)\n`)
    expect(rapport).toBeGreaterThan(1 / 1.5)
    expect(rapport).toBeLessThan(1.5)

    const personne = await browser.newPage()
    await submit(personne, { login: CIBLE, recovery: account(CIBLE).recoveryCodes[0]! })
    await expectSession(personne)
    await personne.close()

    const page = await browser.newPage()
    const grave = await alertes(page, 'SUCCESS_AFTER_FAILURES', 3)
    await expect(grave).toHaveCount(1)
    await expect(grave).toContainText('haute')
    await expect(grave).toContainText(`${id()}.cpt`)
    await page.getByLabel('Règle').selectOption('A1')
    const repetes = page.getByRole('row').filter({ hasText: id() })
    await expect(repetes).toHaveCount(1)
    await expect(repetes).toContainText(/12, la dernière le/)
    await page.close()
    // Ni adresse ni identifiant saisi dans les compteurs ou le journal.
    expect(sql(`SELECT count(*) FROM audit_log t WHERE t::text LIKE '%e2e-fantome%'`)).toBe('0')
    expect(sql(`SELECT count(*) FROM security_counter t WHERE t::text LIKE '%e2e-%'`)).toBe('0')
    attendre()
  })

  test('SEC08 : 25 émissions simultanées, 20 examinées et 5 refusées ; alerte dès le premier refus', async ({ page, context, browser }) => {
    await submit(page, { login: CIBLE, recovery: account(CIBLE).recoveryCodes[1]! })
    await expectSession(page)
    const headers = await session(page, context)
    const inconnue = { imageId: '00000000-0000-4000-8000-000000000000', destinataireId: '00000000-0000-4000-8000-000000000001', modeDegradeAccepte: false }
    const reponses = await Promise.all(Array.from({ length: 25 }, () => post(headers, '/emissions', inconnue)))
    const refusees = reponses.filter((r) => r.status === 429)
    expect(reponses.filter((r) => r.status === 404)).toHaveLength(20)
    expect(refusees).toHaveLength(5)
    for (const r of refusees) {
      expect(Number(r.retryAfter)).toBeGreaterThan(0)
      expect(Number(r.retryAfter)).toBeLessThanOrEqual(60)
      expect(r.body.toString('utf8')).toContain('urn:medimage:problem:rate-limited')
    }
    // Une autre famille du même compte n'est pas touchée.
    expect((await direct('GET', '/images', headers)).status).toBe(200)
    const securite = await browser.newPage()
    await expect(await alertes(securite, 'EMISSION_LIMITED', 4)).toContainText(/haute.*5, la dernière le/)
    await securite.close()
  })

  test('SEC-A05 : dernière place du quota, deux imports simultanés : un seul passe ; la PWA dit pourquoi et jusqu’à quand', async ({ page, context }) => {
    await submit(page, { login: CIBLE, recovery: account(CIBLE).recoveryCodes[2]! })
    await expectSession(page)
    const headers = await session(page, context)
    const tenant = account(CIBLE).tenant
    sql(`UPDATE tenant_policy SET import_files_account = 1 WHERE tenant_id = '${tenant}'`)
    try {
      const file = Buffer.from(dicomSynthetique(64, 64))
      const deux = await Promise.all([envoyer(headers, '/images', file), envoyer(headers, '/images', file)])
      expect(deux.map((r) => r.status).sort()).toEqual([201, 429])
      const refuse = deux.find((r) => r.status === 429)!
      expect(refuse.body.toString('utf8')).toContain('urn:medimage:problem:import-quota-exceeded')
      expect(Number(refuse.retryAfter)).toBeLessThanOrEqual(86_400)

      await nav(page, 'Import')
      await page.getByLabel('Fichier DICOM à importer').setInputFiles({ name: 'synthetique.dcm', mimeType: 'application/dicom', buffer: file })
      await page.getByRole('button', { name: 'Importer', exact: true }).click()
      await expect(page.getByText(/quota d’import de la journée est atteint/)).toBeVisible()
      await expect(page.getByTestId('retry-after')).toHaveText(/^Réessayez dans /)
      expect(sql(`SELECT count(*) FROM image i JOIN account a ON a.id = i.imported_by WHERE a.login = '${CIBLE}'`)).toBe('1')
    } finally {
      sql(`UPDATE tenant_policy SET import_files_account = NULL WHERE tenant_id = '${tenant}'`)
    }
  })

  test('SEC-A03 : objet Java sérialisé envoyé à l’API : 415', async ({ page, context }) => {
    await submit(page, { login: CIBLE, recovery: account(CIBLE).recoveryCodes[3]! })
    await expectSession(page)
    const headers = await session(page, context)
    const objet = Buffer.from('aced0005737200116a6176612e7574696c2e41727261794c697374', 'hex')
    expect((await direct('POST', '/images', { ...headers, 'Content-Type': 'application/x-java-serialized-object' }, objet)).status).toBe(415)
  })
})
