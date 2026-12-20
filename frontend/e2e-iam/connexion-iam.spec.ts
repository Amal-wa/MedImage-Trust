import { createHmac } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { expect, test, type Page } from '@playwright/test'

/**
 * Connexion de bout en bout contre le vrai iam (banc scripts/ci/e2e-iam). Comptes créés par CreateAccount pendant le
 * lancement ; secrets TOTP et codes de secours lus dans E2E_IAM_SECRETS (hors du dépôt), jamais affichés.
 *
 * Ordre choisi pour rester sous le seuil de ralentissement d'iam (5 échecs par adresse et par compte ; une connexion
 * réussie remet le compteur de l'adresse à zéro) : au plus 4 échecs entre deux réussites.
 */
interface TestAccount {
  tenant: string
  password: string
  totpSecret: string
  recoveryCodes: string[]
}

const file = process.env.E2E_IAM_SECRETS
if (!file) throw new Error('E2E_IAM_SECRETS absent : lancer scripts/ci/e2e-iam/run.sh')
const accounts = JSON.parse(readFileSync(file, 'utf8')) as Record<string, TestAccount>
const account = (login: string): TestAccount => {
  const a = accounts[login]
  if (!a) throw new Error(`compte de test absent : ${login}`)
  return a
}
const ETAB_1 = 'Hopital E2E 1'
const ETAB_2 = 'Hopital E2E 2'
const REFUSED = 'Identification refusée. Vérifiez vos informations et réessayez.'
const DB = process.env.E2E_DB_CONTAINER ?? 'medimage-e2e-iam-db-1'

/** RFC 4648 base32 (secret de l'URI otpauth). */
function base32(text: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const c of text.replace(/=+$/, '')) {
    const v = alphabet.indexOf(c)
    if (v < 0) throw new Error('secret TOTP mal formé')
    bits += v.toString(2).padStart(5, '0')
  }
  const bytes: number[] = []
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2))
  return Buffer.from(bytes)
}

/** RFC 6238 : 6 chiffres, pas de 30 s, HMAC-SHA1 (comme iam). */
function totp(secret: string, step: number): string {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const h = createHmac('sha1', base32(secret)).update(counter).digest()
  const o = h[h.length - 1]! & 0x0f
  const n = ((h[o]! & 0x7f) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!
  return String(n % 1_000_000).padStart(6, '0')
}

const currentStep = (): number => Math.floor(Date.now() / 30_000)

/** Lecture en base (superutilisateur de la grappe jetable du banc ; identifiant de test, sans guillemet). */
function sql(query: string): string {
  return execFileSync('docker', ['exec', DB, 'psql', '-X', '-At', '-U', 'postgres', '-d', 'medimage', '-c', query], {
    encoding: 'utf8',
  }).trim()
}

const totpConfirmed = (login: string): string =>
  sql(`SELECT totp_confirmed FROM account WHERE login = '${login.replace(/[^a-z0-9._-]/g, '')}'`)

interface Attempt {
  etab?: string
  login: string
  password?: string
  totp?: string
  recovery?: string
}

async function submit(page: Page, a: Attempt): Promise<void> {
  await page.goto('/connexion')
  await page.getByLabel('Établissement').selectOption({ label: a.etab ?? ETAB_1 })
  await page.getByLabel('Identifiant').fill(a.login)
  await page.getByLabel('Mot de passe').fill(a.password ?? account(a.login).password)
  if (a.recovery !== undefined) {
    await page.getByRole('radio', { name: 'Code de secours' }).check()
    await page.getByRole('textbox', { name: 'Code de secours' }).fill(a.recovery)
  } else {
    await page.getByLabel('Code TOTP (6 chiffres)').fill(a.totp ?? '')
  }
  await page.getByRole('button', { name: 'Se connecter' }).click()
}

async function expectSession(page: Page): Promise<void> {
  await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toBeVisible()
}

/** Refus : toujours le même message générique, aucune session. */
async function expectRefused(page: Page): Promise<string> {
  const notice = page.getByText(REFUSED)
  await expect(notice).toBeVisible()
  await expect(page).toHaveURL(/\/connexion$/)
  await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toHaveCount(0)
  return (await page.locator('main').innerText()).replace(/\s+/g, ' ')
}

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
    expect(new Set(texts).size).toBe(1)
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
