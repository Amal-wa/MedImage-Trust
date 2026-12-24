import { createHmac } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { expect, type Page } from '@playwright/test'

/** Comptes et gestes communs aux scénarios du banc réel ; secrets lus dans E2E_IAM_SECRETS, jamais affichés. */
export interface TestAccount {
  tenant: string
  password: string
  totpSecret: string
  recoveryCodes: string[]
}

const file = process.env.E2E_IAM_SECRETS
if (!file) throw new Error('E2E_IAM_SECRETS absent : lancer scripts/ci/e2e-iam/run.sh')
const accounts = JSON.parse(readFileSync(file, 'utf8')) as Record<string, TestAccount>
export const account = (login: string): TestAccount => {
  const a = accounts[login]
  if (!a) throw new Error(`compte de test absent : ${login}`)
  return a
}
export const ETAB_1 = 'Hopital E2E 1'
export const ETAB_2 = 'Hopital E2E 2'
export const ETAB_3 = 'Hopital E2E 3'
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
export function totp(secret: string, step: number): string {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const h = createHmac('sha1', base32(secret)).update(counter).digest()
  const o = h[h.length - 1]! & 0x0f
  const n = ((h[o]! & 0x7f) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!
  return String(n % 1_000_000).padStart(6, '0')
}

export const currentStep = (): number => Math.floor(Date.now() / 30_000)

/** Lecture en base (superutilisateur de la grappe jetable du banc ; identifiant de test, sans guillemet). */
export function sql(query: string): string {
  return execFileSync('docker', ['exec', DB, 'psql', '-X', '-At', '-U', 'postgres', '-d', 'medimage', '-c', query], {
    encoding: 'utf8',
  }).trim()
}

export const totpConfirmed = (login: string): string =>
  sql(`SELECT totp_confirmed FROM account WHERE login = '${login.replace(/[^a-z0-9._-]/g, '')}'`)

export interface Attempt {
  etab?: string
  login: string
  password?: string
  totp?: string
  recovery?: string
}

export async function submit(page: Page, a: Attempt): Promise<void> {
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

export async function expectSession(page: Page): Promise<void> {
  await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toBeVisible()
}

/** Refus : toujours le même message générique, aucune session. */
export async function expectRefused(page: Page): Promise<string> {
  const notice = page.getByText(REFUSED)
  await expect(notice).toBeVisible()
  await expect(page).toHaveURL(/\/connexion$/)
  await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toHaveCount(0)
  // Écran complet avant de le lire : la liste des établissements arrive après le message.
  await expect(page.getByLabel('Établissement')).toBeEnabled()
  return (await page.locator('main').innerText()).replace(/\s+/g, ' ')
}
