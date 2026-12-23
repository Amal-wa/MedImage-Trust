import { expect, type Page } from '@playwright/test'

export const PASSWORD = 'Synthetique-2026!'
export const TOTP = '123456'
export const TENANT: Record<string, string> = {
  clinicien: 'Hôpital H1 (synthétique)',
  specialiste: 'Hôpital H2 (synthétique)',
  chercheur: 'Laboratoire L1 (synthétique)',
  securite: 'Hôpital H1 (synthétique)',
  admin: 'Hôpital H1 (synthétique)',
}

/** Connexion par le formulaire réel : navigation POST vers iam (simulé), retour, échange du code. */
export async function login(page: Page, user: keyof typeof TENANT | `${string}.ancien`): Promise<void> {
  const base = user.replace('.ancien', '')
  await page.goto('/connexion')
  await page.getByLabel('Établissement').selectOption({ label: TENANT[base] ?? '' })
  await page.getByLabel('Identifiant').fill(user)
  await page.getByLabel('Mot de passe').fill(PASSWORD)
  await page.getByLabel('Code TOTP (6 chiffres)').fill(TOTP)
  await page.getByRole('button', { name: 'Se connecter' }).click()
  await expect(page.getByRole('navigation', { name: 'Navigation principale' })).toBeVisible()
}

export async function logout(page: Page): Promise<void> {
  await page.getByRole('button', { name: 'Se déconnecter' }).click()
  await expect(page.getByRole('heading', { name: /Connexion/ })).toBeVisible()
}

/** Lien du menu → titre de l'écran attendu. */
const TITRE = {
  Import: 'Importer une image DICOM',
  'Images et RONI': 'Images de l’établissement',
  'Émission clinique': 'Émission clinique',
  'Export de recherche': 'Export de recherche',
  'Extraction du lien': 'Extraction du lien patient',
  'Boîte de réception': 'Boîte de réception',
  Vérification: 'Vérification d’une copie',
  'Analyse de copie': 'Analyse d’une copie suspecte',
  Alertes: 'Alertes',
  Journal: 'Journal d’audit',
  Clés: 'Registre des clés publiques',
  Administration: 'Administration',
} as const

/**
 * Suit un lien du menu et attend l'écran demandé. React affiche l'écran suivant dans une transition : juste après le
 * clic, l'ancien écran est encore là. Sans cette attente, un champ de même nom (« Image », présent dans « Émission
 * clinique » et « Export de recherche ») peut être rempli dans l'ancien écran, puis perdu.
 */
export async function nav(page: Page, label: keyof typeof TITRE): Promise<void> {
  await page.getByRole('navigation', { name: 'Navigation principale' }).getByRole('link', { name: label, exact: true }).click()
  await expect(page.getByRole('heading', { level: 1, name: TITRE[label], exact: true })).toBeVisible()
}

/** Fichier DICOM synthétique (marqueur de scénario en tête, préambule, « DICM »). */
export function dicom(marker = 'SYNTHETIQUE'): { name: string; mimeType: string; buffer: Buffer } {
  const b = Buffer.alloc(256)
  b.write(marker, 0, 'ascii')
  b.write('DICM', 128, 'ascii')
  return { name: 'synthetique.dcm', mimeType: 'application/dicom', buffer: b }
}
