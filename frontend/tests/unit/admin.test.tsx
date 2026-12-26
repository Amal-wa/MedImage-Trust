import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { getAccessToken } from '../../src/auth/tokenStore'
import { rolesProblem } from '../../src/screens/Admin'
import { cfg, iam, loginAs, recordRequests, renderAt, server } from './helpers'

const ligne = async (login: string) => (await screen.findByRole('cell', { name: login })).closest('tr')!
const CODE = /^[A-HJKMNP-Z2-9]{4}(-[A-HJKMNP-Z2-9]{4}){3}$/

async function creer(login: string, ...roles: string[]) {
  await userEvent.type(await screen.findByLabelText('Identifiant'), login)
  const form = screen.getByRole('form', { name: 'Créer un compte' })
  for (const r of roles) await userEvent.click(within(form).getByRole('checkbox', { name: r }))
  await userEvent.click(screen.getByRole('button', { name: 'Créer le compte' }))
}

describe('T-SEC10 séparation des rôles', () => {
  it('un administrateur n’a aucun autre rôle', () => {
    expect(rolesProblem(['administrateur'])).toBeNull()
    expect(rolesProblem(['clinicien', 'responsable_securite'])).toBeNull()
    expect(rolesProblem([])).not.toBeNull()
    for (const r of ['clinicien', 'specialiste', 'chercheur', 'responsable_securite'] as const) {
      expect(rolesProblem(['administrateur', r]), r).not.toBeNull()
    }
  })
  it('cumul refusé avant tout envoi', async () => {
    await loginAs('admin')
    renderAt('/administration')
    const seen = recordRequests()
    await creer('mixte-h1', 'Administrateur', 'Clinicien')
    expect(screen.getByText('Un administrateur ne peut avoir aucun autre rôle.')).toBeInTheDocument()
    expect(seen.filter((s) => s.method === 'POST')).toEqual([])
  })
})

describe('CU09 comptes, sur l’hôte iam', () => {
  it('création : code montré une seule fois, compte à activer, aucun mot de passe demandé', async () => {
    await loginAs('admin')
    const seen = recordRequests()
    const { container } = renderAt('/administration')
    await creer('nouveau-clin', 'Clinicien')
    const code = within(await screen.findByTestId('code-activation')).getByText(CODE).textContent!
    expect(within(await ligne('nouveau-clin')).getByText('à activer')).toBeInTheDocument()
    expect(container.querySelector('input[type=password]')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'J’ai remis le code' }))
    expect(container.textContent).not.toContain(code)
    const comptes = seen.filter((s) => s.url.includes('/admin/comptes'))
    expect(comptes.length).toBeGreaterThan(1)
    expect(comptes.every((s) => s.url.startsWith(`${cfg.iamOrigin}/admin/comptes`))).toBe(true)
    expect(seen.some((s) => s.url.includes(code))).toBe(false)
    expect(JSON.stringify([{ ...sessionStorage }, { ...localStorage }])).not.toContain(code)
  })

  it('identifiant pris : message précis, aucun code', async () => {
    await loginAs('admin')
    renderAt('/administration')
    await creer('clinicien', 'Clinicien')
    expect(await screen.findByText('Cet identifiant est déjà pris dans votre établissement.')).toBeInTheDocument()
    expect(screen.queryByTestId('code-activation')).toBeNull()
  })

  it('son propre compte : aucune action proposée', async () => {
    await loginAs('admin')
    renderAt('/administration')
    const tr = await ligne('admin')
    expect(within(tr).queryAllByRole('button')).toEqual([])
    expect(within(tr).getByText('votre compte')).toBeInTheDocument()
  })

  it('second facteur : confirmation demandée, puis code ; un compte à activer reçoit un nouveau code', async () => {
    await loginAs('admin')
    renderAt('/administration')
    const tr = await ligne('clinicien')
    const seen = recordRequests()
    await userEvent.click(within(tr).getByRole('button', { name: 'Réinitialiser le second facteur' }))
    expect(seen).toEqual([])
    await userEvent.click(within(tr).getByRole('button', { name: 'Confirmer la réinitialisation' }))
    const premier = within(await screen.findByTestId('code-activation')).getByText(CODE).textContent
    await waitFor(async () => expect(within(await ligne('clinicien')).getByText('à activer')).toBeInTheDocument())
    await userEvent.click(within(await ligne('clinicien')).getByRole('button', { name: 'Nouveau code' }))
    await waitFor(() =>
      expect(within(screen.getByTestId('code-activation')).getByText(CODE).textContent).not.toBe(premier),
    )
  })

  it('désactivation : état à jour, nouvelle connexion refusée', async () => {
    await loginAs('admin')
    renderAt('/administration')
    const tr = await ligne('clinicien')
    await userEvent.click(within(tr).getByRole('button', { name: 'Modifier' }))
    await userEvent.click(within(tr).getByRole('checkbox', { name: 'actif' }))
    await userEvent.click(within(tr).getByRole('button', { name: 'Enregistrer' }))
    await waitFor(async () => expect(within(await ligne('clinicien')).getByText('désactivé')).toBeInTheDocument())
    await expect(loginAs('clinicien')).rejects.toThrow('refused')
  })

  it('mot de passe oublié : confirmation, puis code ; la session ouverte est refusée tout de suite, l’ancien mot de passe aussi', async () => {
    await loginAs('clinicien')
    const ouverte = getAccessToken()!
    expect(iam.isLive(ouverte)).toBe(true)
    await loginAs('admin')
    renderAt('/administration')
    const tr = await ligne('clinicien')
    const seen = recordRequests()
    await userEvent.click(within(tr).getByRole('button', { name: 'Mot de passe oublié' }))
    expect(within(tr).getByText(/Vérifiez l’identité de la personne/)).toBeInTheDocument()
    expect(seen).toEqual([])
    await userEvent.click(within(tr).getByRole('button', { name: 'Confirmer et émettre un code' }))
    expect(within(await screen.findByTestId('code-activation')).getByText(CODE)).toBeInTheDocument()
    await waitFor(async () => expect(within(await ligne('clinicien')).getByText('à activer')).toBeInTheDocument())
    expect(iam.isLive(ouverte)).toBe(false)
    await expect(loginAs('clinicien')).rejects.toThrow('refused')
  })

  it('unité : facultative, celle de l’administrateur par défaut ; format contrôlé avant tout envoi', async () => {
    await loginAs('admin')
    renderAt('/administration')
    await creer('sans-unite', 'Clinicien')
    expect(within(await ligne('sans-unite')).getByText('H1')).toBeInTheDocument()
    const seen = recordRequests()
    await userEvent.type(screen.getByLabelText('Unité (facultatif)'), 'Radio 2')
    await creer('avec-unite', 'Clinicien')
    expect(screen.getByText(/^Unité : 32 caractères au plus/)).toBeInTheDocument()
    expect(seen.filter((s) => s.method === 'POST')).toEqual([])
    await userEvent.clear(screen.getByLabelText('Unité (facultatif)'))
    await userEvent.type(screen.getByLabelText('Unité (facultatif)'), 'Radio-2')
    await userEvent.click(screen.getByRole('button', { name: 'Créer le compte' }))
    expect(within(await ligne('avec-unite')).getByText('Radio-2')).toBeInTheDocument()
    expect(screen.getByLabelText('Unité (facultatif)')).toHaveValue('')
  })

  it('authentification ancienne : ré-authentification demandée avant la création (SEC02)', async () => {
    await loginAs('admin.ancien')
    renderAt('/administration')
    await creer('nouveau-clin', 'Clinicien')
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
    expect(screen.queryByTestId('code-activation')).toBeNull()
  })

  it('plus de cinquante comptes : page suivante, sans doublon', async () => {
    const page = (de: number, n: number) =>
      Array.from({ length: n }, (_, i) => ({
        id: `60000000-0000-4000-8000-${String(de + i).padStart(12, '0')}`,
        identifiant: `compte-${String(de + i).padStart(3, '0')}`, roles: ['clinicien'], etab: 'H1', actif: true, etat: 'actif',
      }))
    server.use(
      http.get(`${cfg.iamOrigin}/admin/comptes`, ({ request }) =>
        new URL(request.url).searchParams.get('curseur') === 'compte-049'
          ? HttpResponse.json({ comptes: page(50, 5) })
          : HttpResponse.json({ comptes: page(0, 50), suivant: 'compte-049' }),
      ),
    )
    await loginAs('admin')
    renderAt('/administration')
    await userEvent.click(await screen.findByRole('button', { name: 'Afficher plus de comptes' }))
    await screen.findByRole('cell', { name: 'compte-054' })
    expect(screen.getAllByRole('cell', { name: /^compte-/ })).toHaveLength(55)
    expect(screen.queryByRole('button', { name: 'Afficher plus de comptes' })).toBeNull()
  })

  it('réglage de l’établissement : oui ou non, envoyé tel quel et relu', async () => {
    await loginAs('admin')
    const seen = recordRequests()
    renderAt('/administration')
    const choix = await screen.findByLabelText(/Exiger que la RONI soit validée par une autre personne/)
    expect(within(choix).getAllByRole('option').map((o) => o.textContent)).toEqual(['Oui', 'Non'])
    expect(choix).toHaveValue('non')
    await userEvent.selectOptions(choix, 'oui')
    await userEvent.click(within(choix.closest('form')!).getByRole('button', { name: 'Enregistrer' }))
    await waitFor(() => expect(seen.filter((s) => s.method === 'PUT').map((s) => new URL(s.url).pathname)).toEqual(['/api/admin/parametres/deuxieme_personne']))
    expect(await screen.findByLabelText(/Exiger que la RONI/)).toHaveValue('oui')
  })

  it('quota d’import : un nombre entre ses bornes, envoyé en texte ; hors bornes, rien n’est envoyé', async () => {
    await loginAs('admin')
    const seen = recordRequests()
    renderAt('/administration')
    const champ = await screen.findByLabelText('Fichiers importés par jour et par compte, au plus')
    expect(champ).toHaveValue(200)
    expect([champ.getAttribute('type'), champ.getAttribute('min'), champ.getAttribute('max')]).toEqual(['number', '1', '2000'])
    const enregistrer = within(champ.closest('form')!).getByRole('button', { name: 'Enregistrer' })
    await userEvent.clear(champ)
    await userEvent.type(champ, '2001')
    await userEvent.click(enregistrer)
    expect(champ).toBeInvalid()
    expect(seen.filter((s) => s.method === 'PUT')).toEqual([])
    await userEvent.clear(champ)
    await userEvent.type(champ, '350')
    await userEvent.click(enregistrer)
    await waitFor(() => expect(seen.filter((s) => s.method === 'PUT').map((s) => new URL(s.url).pathname)).toEqual(['/api/admin/parametres/import_fichiers_compte']))
    expect(await screen.findByLabelText('Fichiers importés par jour et par compte, au plus')).toHaveValue(350)
  })

  it('simulateur : tout autre rôle reçoit 404', async () => {
    await loginAs('securite')
    expect(iam.admin('GET', '/admin/comptes', new URLSearchParams(), null, '').status).toBe(401)
    const seen = recordRequests()
    renderAt('/administration')
    expect(await screen.findByTestId('introuvable')).toBeInTheDocument()
    expect(seen.filter((s) => s.url.includes('/admin/'))).toEqual([])
  })
})
