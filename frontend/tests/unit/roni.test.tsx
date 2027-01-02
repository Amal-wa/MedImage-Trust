import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { IDS } from '../../src/mocks/apiHandlers'
import { liveObjectUrlCount } from '../../src/ui/objectUrls'
import { cfg, loginAs, recordRequests, renderAt, requestsSettled, server } from './helpers'

describe('T-SEC-M02 validation humaine de la RONI ; motif obligatoire pour un refus', () => {
  it('aperçu étiqueté avec la RONI superposée, puis validation', async () => {
    await loginAs('clinicien')
    renderAt(`/images/${IDS.imgRoni}/roni`)
    expect(await screen.findByText('Aperçu non diagnostique')).toBeInTheDocument()
    expect(await screen.findByTestId('roni-overlay')).toBeInTheDocument()
    await userEvent.click(screen.getByLabelText('Afficher la RONI superposée'))
    expect(screen.queryByTestId('roni-overlay')).toBeNull()
    const valider = screen.getByRole('button', { name: 'Valider la RONI' })
    expect(valider).toBeDisabled()
    await userEvent.click(screen.getByLabelText(/aucun texte n’est incrusté/))
    await userEvent.click(valider)
    expect(await screen.findByText('RONI validée : l’image est marquable.')).toBeInTheDocument()
    expect(screen.getByTestId('etat-image').textContent).toBe('Marquable (RONI validée)')
  })

  it('refus sans motif : bloqué, aucune requête ; avec motif : envoyé', async () => {
    await loginAs('specialiste')
    const seen = recordRequests()
    renderAt(`/images/${IDS.imgRoni}/roni`)
    await userEvent.click(await screen.findByRole('button', { name: 'Refuser la RONI' }))
    await userEvent.click(screen.getByRole('button', { name: 'Confirmer le refus' }))
    expect(screen.getByText(/Le motif est obligatoire/)).toBeInTheDocument()
    expect(screen.getByLabelText('Motif du refus (obligatoire)')).toHaveAttribute('aria-invalid', 'true')
    expect(seen.filter((s) => s.url.endsWith('/decision-roni'))).toHaveLength(0)
    // Liste fermée : aucun champ de texte libre, où une donnée de santé pourrait être écrite.
    expect(screen.queryByRole('textbox')).toBeNull()
    await userEvent.selectOptions(screen.getByLabelText('Motif du refus (obligatoire)'), 'zone_utile_couverte')
    await userEvent.click(screen.getByRole('button', { name: 'Confirmer le refus' }))
    await waitFor(() => expect(seen.filter((s) => s.url.endsWith('/decision-roni'))).toHaveLength(1))
    expect(await screen.findByText(/Refus enregistré/)).toBeInTheDocument()
    expect(screen.getByTestId('etat-image').textContent).toBe('Non marquable')
  })
})

describe('T-SEC04 écran quitté pendant le chargement de l’aperçu', () => {
  it('URL blob: révoquée à l’arrivée de l’image, masque jamais demandé', async () => {
    await loginAs('clinicien')
    let repondre = () => {}
    const retenue = new Promise<void>((r) => {
      repondre = r
    })
    server.use(
      http.get(`${cfg.apiOrigin}/api/images/${IDS.imgRoni}/apercu`, async () => {
        await retenue
        return new HttpResponse(new Uint8Array([1]), { headers: { 'Content-Type': 'image/png' } })
      }),
    )
    const seen = recordRequests()
    const cree = vi.spyOn(URL, 'createObjectURL')
    const { unmount } = renderAt(`/images/${IDS.imgRoni}/roni`)
    await waitFor(() => expect(seen.some((s) => s.url.endsWith('/apercu'))).toBe(true))
    unmount()
    repondre()
    await waitFor(() => expect(cree).toHaveBeenCalledTimes(1))
    await requestsSettled()
    expect(liveObjectUrlCount()).toBe(0)
    expect(seen.filter((s) => s.url.endsWith('/roni-masque'))).toHaveLength(0)
  })
})

describe('politique « deuxième personne » de l’établissement', () => {
  const uneImage = {
    id: IDS.imgRoni, etat: 'roni_proposee', modalite: 'CT', lignes: 512, colonnes: 512, importeeLe: '2026-12-01T09:00:00Z',
    sha256: 'a'.repeat(64), roni: { blocs: 1210, blocsRequis: 290, versionProfil: '4' },
  }

  it('image importée par ce compte : pas de validation possible, le refus reste possible', async () => {
    await loginAs('clinicien')
    server.use(
      http.get(`${cfg.apiOrigin}/api/images/${IDS.imgRoni}`, () =>
        HttpResponse.json({ ...uneImage, validationAutrePersonne: true }),
      ),
    )
    renderAt(`/images/${IDS.imgRoni}/roni`)
    expect((await screen.findByTestId('autre-personne')).textContent).toContain('une autre personne')
    expect(screen.queryByRole('button', { name: 'Valider la RONI' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Refuser la RONI' })).toBeEnabled()
  })

  it('refus du serveur (politique activée entre-temps) : message explicite', async () => {
    await loginAs('clinicien')
    server.use(
      http.post(`${cfg.apiOrigin}/api/images/${IDS.imgRoni}/decision-roni`, () =>
        HttpResponse.json(
          { type: 'urn:medimage:problem:second-person-required', title: 'x', status: 409, correlationId: 'corr-2p' },
          { status: 409, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      ),
    )
    renderAt(`/images/${IDS.imgRoni}/roni`)
    await userEvent.click(await screen.findByLabelText(/aucun texte n’est incrusté/))
    await userEvent.click(screen.getByRole('button', { name: 'Valider la RONI' }))
    expect(await screen.findByText(/demande qu'une autre personne valide/)).toBeInTheDocument()
  })
})

describe('T-SEC-D08 T-SEC-M04 statut « non marquable » affiché tel quel, sans moyen de le forcer', () => {
  it('RM05 AC09 motif affiché ; aucun bouton de décision ni de forçage', async () => {
    await loginAs('clinicien')
    renderAt(`/images/${IDS.imgNonMarquable}/roni`)
    const notice = await screen.findByTestId('non-marquable')
    expect(notice.textContent).toContain('Capacité de la RONI insuffisante')
    expect(notice.textContent).toContain('ne peut pas être modifié')
    const buttons = screen.queryAllByRole('button').map((b) => b.textContent ?? '')
    expect(buttons.filter((t) => /valider|forcer|marquer|refuser/i.test(t))).toEqual([])
  })

  it('annotation incrustée déclarée : aucun aperçu demandé ni affiché', async () => {
    await loginAs('clinicien')
    const seen = recordRequests()
    server.use(
      http.get(`${cfg.apiOrigin}/api/images/${IDS.imgNonMarquable}`, () =>
        HttpResponse.json({
          id: IDS.imgNonMarquable, etat: 'non_marquable', motifNonMarquable: 'annotation_incrustee', modalite: 'CR',
          lignes: 256, colonnes: 256, importeeLe: '2026-12-01T09:05:00Z', sha256: 'a'.repeat(64),
        }),
      ),
    )
    renderAt(`/images/${IDS.imgNonMarquable}/roni`)
    expect(await screen.findByTestId('apercu-refuse')).toBeInTheDocument()
    expect(screen.queryByTestId('preview')).toBeNull()
    expect(seen.filter((s) => /apercu|roni-masque/.test(s.url))).toHaveLength(0)
  })
})
