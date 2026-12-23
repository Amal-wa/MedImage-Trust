import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { beforeEach, describe, expect, it } from 'vitest'
import { canonicalActivationCode } from '../../src/auth/activation'
import { getAccessToken } from '../../src/auth/tokenStore'
import { DEMO_PASSWORD, DEMO_TOTP, DEMO_TOTP_SECRET, TENANTS } from '../../src/mocks/iamCore'
import { cfg, iam, loginAs, logoutLocal, recordRequests, renderAt, server } from './helpers'

const PHRASE = 'Une phrase synthetique 2026'
let code = ''

/** Compte créé par l'administrateur ; `id` donné : second facteur réinitialisé. */
async function emettre(login: string, reset = false): Promise<string> {
  await loginAs('admin')
  const vide = new URLSearchParams()
  let path = '/admin/comptes'
  if (reset) {
    const liste = JSON.parse(iam.admin('GET', path, vide, getAccessToken(), '').body!) as { comptes: { id: string; identifiant: string }[] }
    path += `/${liste.comptes.find((c) => c.identifiant === login)!.id}/second-facteur`
  }
  const r = iam.admin('POST', path, vide, getAccessToken(), JSON.stringify({ identifiant: login, roles: ['clinicien'] }))
  await logoutLocal()
  return (JSON.parse(r.body!) as { codeActivation: string }).codeActivation
}

async function commencer(login: string, saisie: string) {
  const vue = renderAt('/activation')
  await waitFor(() => expect(screen.getByLabelText('Établissement')).toBeEnabled())
  await userEvent.selectOptions(screen.getByLabelText('Établissement'), TENANTS.H1)
  await userEvent.type(screen.getByLabelText('Identifiant'), login)
  await userEvent.type(screen.getByLabelText('Code d’activation'), saisie)
  await userEvent.click(screen.getByRole('button', { name: 'Continuer' }))
  return vue
}

async function terminer(motDePasse: string, totp: string, confirmation = motDePasse) {
  await userEvent.type(await screen.findByLabelText(/^(Nouveau mot de passe|Mot de passe actuel)$/), motDePasse)
  const confirmer = screen.queryByLabelText('Confirmer le mot de passe')
  if (confirmer) await userEvent.type(confirmer, confirmation)
  await userEvent.type(screen.getByLabelText('Code TOTP (6 chiffres)'), totp)
  await userEvent.click(screen.getByRole('button', { name: 'Activer le compte' }))
}

describe('Activation d’un compte neuf', () => {
  beforeEach(async () => {
    code = await emettre('nouveau-clin')
  })

  it('le titulaire choisit son mot de passe et enrôle son application ; codes de secours montrés une fois', async () => {
    const seen = recordRequests()
    await commencer('Nouveau-Clin ', code.toLowerCase().replaceAll('-', ' '))
    expect((await screen.findByTestId('secret-totp')).textContent?.replaceAll(' ', '')).toBe(DEMO_TOTP_SECRET)
    await terminer(PHRASE, DEMO_TOTP)
    const codes = within(await screen.findByTestId('codes-secours')).getAllByRole('listitem')
    expect(codes).toHaveLength(10)
    expect(screen.queryByTestId('secret-totp')).toBeNull()
    // Rien dans une adresse, aucun jeton envoyé, rien de stocké.
    const secrets = [code, code.replaceAll('-', ''), PHRASE, DEMO_TOTP_SECRET, codes[0]!.textContent!]
    const stored = JSON.stringify([{ ...sessionStorage }, { ...localStorage }])
    for (const s of secrets) {
      expect(seen.some((r) => r.url.includes(encodeURIComponent(s)))).toBe(false)
      expect(stored).not.toContain(s)
    }
    expect(seen.filter((r) => r.url.includes('/activation/')).every((r) => !r.headers.has('Authorization'))).toBe(true)
    expect(getAccessToken()).toBeNull()
    await userEvent.click(screen.getByRole('link', { name: 'J’ai noté mes codes, me connecter' }))
    expect(await screen.findByRole('heading', { name: /Connexion/ })).toBeInTheDocument()
  })

  it('code utilisé : refusé ensuite', async () => {
    await commencer('nouveau-clin', code)
    await terminer(PHRASE, DEMO_TOTP)
    await screen.findByTestId('codes-secours')
    const claim = { tenant: TENANTS.H1, identifiant: 'nouveau-clin', code }
    expect(iam.activation('debut', JSON.stringify(claim)).status).toBe(400)
  })

  it('mot de passe trop court, confirmation différente, TOTP faux : corrigés sans nouveau code', async () => {
    await commencer('nouveau-clin', code)
    await terminer(PHRASE, DEMO_TOTP, `${PHRASE}x`)
    expect(await screen.findByText('Les deux mots de passe sont différents.')).toBeInTheDocument()
    const vider = async () => {
      for (const l of ['Nouveau mot de passe', 'Confirmer le mot de passe', 'Code TOTP (6 chiffres)']) await userEvent.clear(screen.getByLabelText(l))
    }
    await vider()
    await terminer('trop court', DEMO_TOTP)
    expect(await screen.findByText('Mot de passe trop court : 12 caractères au moins.')).toBeInTheDocument()
    await vider()
    await terminer(PHRASE, '000000')
    expect(await screen.findByText(/Code TOTP refusé/)).toBeInTheDocument()
    await vider()
    await terminer(PHRASE, DEMO_TOTP)
    expect(await screen.findByTestId('codes-secours')).toBeInTheDocument()
  })

  it('code faux et identifiant inconnu : même message', async () => {
    const textes: string[] = []
    for (const [login, c] of [['nouveau-clin', 'AAAA-AAAA-AAAA-AAAA'], ['inconnu', code]] as const) {
      const vue = await commencer(login, c)
      textes.push((await screen.findByRole('alert')).textContent ?? '')
      vue.unmount()
    }
    expect(textes[0]).toMatch(/Activation refusée/)
    expect(textes[1]).toBe(textes[0])
  })

  it('trop de tentatives et service indisponible : messages distincts', async () => {
    server.use(http.post(`${cfg.iamOrigin}/activation/debut`, () => HttpResponse.json({ error: 'x' }, { status: 429, headers: { 'Retry-After': '12' } })))
    await commencer('nouveau-clin', code)
    expect(await screen.findByText(/Trop de tentatives/)).toBeInTheDocument()
    expect(screen.getByTestId('retry-after')).toHaveTextContent('12 s')
    server.use(http.post(`${cfg.iamOrigin}/activation/debut`, () => HttpResponse.error()))
    await userEvent.click(screen.getByRole('button', { name: 'Continuer' }))
    expect(await screen.findByText(/indisponible/)).toBeInTheDocument()
  })
})

describe('Second facteur réinitialisé', () => {
  it('mot de passe actuel exigé ; un autre est refusé sans détail', async () => {
    code = await emettre('clinicien', true)
    await commencer('clinicien', code)
    expect(await screen.findByLabelText('Mot de passe actuel')).toBeInTheDocument()
    expect(screen.queryByLabelText('Confirmer le mot de passe')).toBeNull()
    await terminer('un autre mot de passe', DEMO_TOTP)
    expect(await screen.findByText(/Activation refusée/)).toBeInTheDocument()
    await terminer(DEMO_PASSWORD, DEMO_TOTP)
    expect(await screen.findByTestId('codes-secours')).toBeInTheDocument()
  })
})

describe('Écran d’activation', () => {
  it('lien depuis la connexion ; code mal formé refusé avant tout envoi', async () => {
    renderAt('/connexion')
    await userEvent.click(await screen.findByRole('link', { name: 'J’ai un code d’activation' }))
    expect(await screen.findByRole('heading', { name: 'Activer mon compte' })).toBeInTheDocument()
    await waitFor(() => expect(screen.getByLabelText('Établissement')).toBeEnabled())
    const seen = recordRequests()
    await userEvent.type(screen.getByLabelText('Identifiant'), 'nouveau-clin')
    await userEvent.type(screen.getByLabelText('Code d’activation'), '1234')
    await userEvent.click(screen.getByRole('button', { name: 'Continuer' }))
    expect(screen.getByText(/16 caractères/)).toBeInTheDocument()
    expect(seen).toEqual([])
  })
  it('session ouverte : retour à l’accueil', async () => {
    await loginAs('clinicien')
    renderAt('/activation')
    expect(await screen.findByRole('navigation', { name: 'Navigation principale' })).toBeInTheDocument()
  })
  it('forme du code, comme iam', () => {
    expect(canonicalActivationCode('abcd-efgh jkmn-pqrs')).toBe('ABCDEFGHJKMNPQRS')
    for (const c of ['', 'ABCD', 'ABCDEFGHJKMNPQR0', 'ABCDEFGHJKMNPQRI', 'A'.repeat(33)]) expect(canonicalActivationCode(c)).toBeNull()
  })
})
