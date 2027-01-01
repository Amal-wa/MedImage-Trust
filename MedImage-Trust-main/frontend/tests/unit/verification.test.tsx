import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { dicomFile, loginAs, renderAt } from './helpers'

const LONG = { timeout: 5000 }

async function verify(marker: string) {
  await loginAs('specialiste')
  renderAt('/verification')
  await userEvent.upload(screen.getByLabelText('Copie DICOM à vérifier'), dicomFile(marker))
  await userEvent.click(screen.getByRole('button', { name: 'Vérifier' }))
  return screen.findByTestId('verdict', {}, LONG)
}

describe('T-SEC-K05 vérification : verdict et motif de la liste fermée du serveur, affichés tels quels', () => {
  it('copie conforme', async () => {
    await verify('SYNTHETIQUE')
    expect(screen.getByTestId('verdict-code').textContent).toBe('conforme')
    expect(screen.getByTestId('motif-code').textContent).toBe('preuve_valide')
  })
  it('clé révoquée : non conforme, motif cle_revoquee', async () => {
    const v = await verify('SYNTHETIQUE revoquee')
    expect(screen.getByTestId('verdict-code').textContent).toBe('non_conforme')
    expect(screen.getByTestId('motif-code').textContent).toBe('cle_revoquee')
    expect(v).toHaveAttribute('data-kind', 'avertissement')
  })
  it('falsification : signature_invalide', async () => {
    await verify('SYNTHETIQUE falsifie')
    expect(screen.getByTestId('motif-code').textContent).toBe('signature_invalide')
  })
})
