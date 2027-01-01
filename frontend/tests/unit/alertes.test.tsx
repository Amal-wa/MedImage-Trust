import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import type { Alerte } from '../../src/api/types'
import { cfg, loginAs, recordRequests, renderAt, server } from './helpers'

const envois = (seen: { method: string }[]) => seen.filter((s) => s.method === 'POST')
const ligne = (id: string) => screen.getByRole('button', { name: `Qualifier l’alerte n° ${id}` }).closest('tr')!

/** Écran des alertes, formulaire ouvert sur l'alerte 41. */
async function ouvrir() {
  await loginAs('securite')
  renderAt('/alertes')
  await userEvent.click(await screen.findByRole('button', { name: 'Qualifier l’alerte n° 41' }))
  expect(screen.getByRole('heading', { name: /Qualifier l’alerte n° 41/ })).toHaveFocus()
}
const enregistrer = () => userEvent.click(screen.getByRole('button', { name: 'Enregistrer la qualification' }))

describe('CU10 qualification des alertes', () => {
  it('BF10 statut obligatoire : sans statut, erreur affichée et aucune requête', async () => {
    await ouvrir()
    const seen = recordRequests()
    await userEvent.type(screen.getByLabelText('Commentaire (facultatif)'), 'vu')
    await enregistrer()
    expect(screen.getByText('Le statut est obligatoire.')).toBeInTheDocument()
    expect(screen.getByLabelText('Statut (obligatoire)')).toBeInvalid()
    expect(envois(seen)).toEqual([])
  })

  it('BF10 commentaire : 500 caractères acceptés, 501 refusés sans requête ; compteur à jour', async () => {
    await ouvrir()
    const seen = recordRequests()
    const champ = screen.getByLabelText('Commentaire (facultatif)')
    await userEvent.selectOptions(screen.getByLabelText('Statut (obligatoire)'), 'Examinée')
    await userEvent.click(champ)
    await userEvent.paste('é'.repeat(501))
    expect(screen.getByTestId('compteur')).toHaveTextContent('501 / 500 caractères')
    expect(screen.getByText('Le commentaire dépasse 500 caractères.')).toBeInTheDocument()
    await enregistrer()
    expect(envois(seen)).toEqual([])

    await userEvent.clear(champ)
    await userEvent.paste('🩺'.repeat(500))
    expect(screen.getByTestId('compteur')).toHaveTextContent('500 / 500 caractères')
    await enregistrer()
    await waitFor(() => expect(ligne('41')).toHaveTextContent('Examinée'))
    expect(envois(seen)).toHaveLength(1)
  })

  it('BF10 qualification existante affichée, commentaire comme simple texte ; sinon « Non qualifiée »', async () => {
    const alerte = (id: string, qualification: Alerte['qualification']): Alerte => ({
      id, regle: 'A1', horodatage: '2026-12-03T08:00:00Z', gravite: 'moyenne', qualification,
    })
    const piege = '<img src=x onerror="alert(1)"> essai légitime'
    server.use(
      http.get(`${cfg.apiOrigin}/api/alertes`, () =>
        HttpResponse.json({
          elements: [
            alerte('12', { statut: 'faux_positive', commentaire: piege, auteur: 'psd-rs-h1', horodatage: '2026-12-03T09:00:00Z' }),
            alerte('11', null),
          ],
        }),
      ),
    )
    await loginAs('securite')
    const { container } = renderAt('/alertes')
    await screen.findByRole('table')
    expect(ligne('12')).toHaveTextContent('Faux positif')
    expect(ligne('12')).toHaveTextContent(piege)
    expect(ligne('12')).toHaveTextContent(/Par psd-rs-h1, le 03\/12\/2026/)
    expect(container.querySelector('img')).toBeNull()
    expect(ligne('11')).toHaveTextContent('Non qualifiée')
  })

  it('BF10 succès : résultat annoncé, liste rechargée, formulaire fermé ; la plus récente remplace la précédente', async () => {
    await ouvrir()
    await userEvent.selectOptions(screen.getByLabelText('Statut (obligatoire)'), 'Enquête ouverte')
    const seen = recordRequests()
    await enregistrer()
    const annonce = await screen.findByText('Alerte n° 41 qualifiée : Enquête ouverte.')
    expect(annonce.closest('[aria-live="polite"]')).not.toBeNull()
    await waitFor(() => expect(ligne('41')).toHaveTextContent('Enquête ouverte'))
    expect(seen.map((s) => `${s.method} ${new URL(s.url).pathname}`)).toEqual(['POST /api/alertes/41/qualification', 'GET /api/alertes'])
    expect(screen.queryByRole('button', { name: 'Enregistrer la qualification' })).toBeNull()

    await userEvent.click(screen.getByRole('button', { name: 'Qualifier l’alerte n° 41' }))
    await userEvent.selectOptions(screen.getByLabelText('Statut (obligatoire)'), 'Examinée')
    await enregistrer()
    await waitFor(() => expect(ligne('41')).toHaveTextContent('Examinée'))
    expect(ligne('41')).not.toHaveTextContent('Enquête ouverte')
    expect(ligne('39')).toHaveTextContent('Non qualifiée')
  })

  it('BF10 refus du serveur : erreur générique, saisie gardée', async () => {
    server.use(http.post(`${cfg.apiOrigin}/api/alertes/:id/qualification`, () =>
      HttpResponse.json({ type: 'about:blank', title: 'Not Found', status: 404, correlationId: 'corr-x' }, { status: 404 })))
    await ouvrir()
    await userEvent.selectOptions(screen.getByLabelText('Statut (obligatoire)'), 'Examinée')
    await userEvent.type(screen.getByLabelText('Commentaire (facultatif)'), 'vu')
    await enregistrer()
    expect(await screen.findByTestId('correlation-id')).toHaveTextContent('corr-x')
    expect(screen.getByLabelText('Commentaire (facultatif)')).toHaveValue('vu')
    expect(screen.getByTestId('annonce')).toBeEmptyDOMElement()
  })

  it('BF10 filtre par qualification, cumulé avec la règle', async () => {
    await loginAs('securite')
    renderAt('/alertes')
    await screen.findByRole('table')
    const seen = recordRequests()
    await userEvent.selectOptions(screen.getByLabelText('Qualification'), 'Non qualifiées')
    await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(3))
    await userEvent.selectOptions(screen.getByLabelText('Règle'), 'A1')
    await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(2))
    await userEvent.selectOptions(screen.getByLabelText('Qualification'), 'Faux positif')
    expect(await screen.findByText('Aucune alerte.')).toBeInTheDocument()
    expect(seen.map((s) => new URL(s.url).search)).toEqual(['?statut=aucun', '?regle=A1&statut=aucun', '?regle=A1&statut=faux_positive'])
  })
})
