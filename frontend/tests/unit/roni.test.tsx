import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { IDS } from '../../src/mocks/apiHandlers'
import { loginAs, recordRequests, renderAt } from './helpers'

describe('T-SEC-M02 validation humaine de la RONI ; motif obligatoire pour un refus', () => {
  it('aperçu étiqueté avec la RONI superposée, puis validation', async () => {
    await loginAs('clinicien')
    renderAt(`/images/${IDS.imgRoni}/roni`)
    expect(await screen.findByText('Aperçu non diagnostique')).toBeInTheDocument()
    expect(await screen.findByTestId('roni-overlay')).toBeInTheDocument()
    await userEvent.click(screen.getByLabelText('Afficher la RONI superposée'))
    expect(screen.queryByTestId('roni-overlay')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Valider la RONI' }))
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
    await userEvent.type(screen.getByLabelText('Motif du refus (obligatoire)'), 'La RONI recouvre une zone utile')
    await userEvent.click(screen.getByRole('button', { name: 'Confirmer le refus' }))
    await waitFor(() => expect(seen.filter((s) => s.url.endsWith('/decision-roni'))).toHaveLength(1))
    expect(await screen.findByText(/Refus enregistré/)).toBeInTheDocument()
    expect(screen.getByTestId('etat-image').textContent).toBe('Non marquable')
  })
})

describe('T-SEC-D08 T-SEC-M04 statut « non marquable » affiché tel quel, sans moyen de le forcer', () => {
  it('motif affiché ; aucun bouton de décision ni de forçage', async () => {
    await loginAs('clinicien')
    renderAt(`/images/${IDS.imgNonMarquable}/roni`)
    const notice = await screen.findByTestId('non-marquable')
    expect(notice.textContent).toContain('Capacité de la RONI insuffisante')
    expect(notice.textContent).toContain('ne peut pas être modifié')
    const buttons = screen.queryAllByRole('button').map((b) => b.textContent ?? '')
    expect(buttons.filter((t) => /valider|forcer|marquer|refuser/i.test(t))).toEqual([])
  })
})
