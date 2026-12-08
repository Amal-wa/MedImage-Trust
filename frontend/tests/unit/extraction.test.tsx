import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { dicomFile, loginAs, renderAt } from './helpers'

describe('T-SEC03 extraction du lien : référence affichée, effacée ; refus traité comme introuvable', () => {
  it('référence affichée puis effacée à la demande', async () => {
    await loginAs('clinicien')
    renderAt('/extraction')
    await userEvent.upload(screen.getByLabelText(/Copie DICOM/), dicomFile())
    await userEvent.click(screen.getByRole('button', { name: /Extraire/ }))
    expect((await screen.findByTestId('reference')).textContent).toBe('DOSSIER-SYN-0042')
    await userEvent.click(screen.getByRole('button', { name: /Effacer/ }))
    expect(screen.queryByTestId('reference')).toBeNull()
  })
  it('copie sans jeton ou hors droit : « Ressource introuvable. »', async () => {
    await loginAs('clinicien')
    renderAt('/extraction')
    await userEvent.upload(screen.getByLabelText(/Copie DICOM/), dicomFile('SYNTHETIQUE sans-jeton'))
    await userEvent.click(screen.getByRole('button', { name: /Extraire/ }))
    expect(await screen.findByText('Ressource introuvable.')).toBeInTheDocument()
    expect(screen.queryByTestId('reference')).toBeNull()
  })
})
