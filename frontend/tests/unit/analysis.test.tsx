import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { dicomFile, loginAs, renderAt } from './helpers'

const LONG = { timeout: 5000 }

async function analyse(marker: string) {
  await loginAs('securite')
  renderAt('/analyse')
  await userEvent.upload(screen.getByLabelText('Copie suspecte (DICOM)'), dicomFile(marker))
  await userEvent.click(screen.getByRole('button', { name: 'Analyser' }))
  return screen.findByTestId('rapport', {}, LONG)
}

describe('T-SEC-D04 analyse de copie : liste éventuellement vide d’accusés, jamais un verdict forcé', () => {
  it('attribution : accusé avec score et confiance, présenté comme indicatif', async () => {
    const r = await analyse('SYNTHETIQUE fuite')
    expect(r.textContent).toContain('Spécialiste B (synthétique)')
    expect(r.textContent).toContain('31.2')
    expect(r.textContent).toContain('Ce rapport n’est pas une preuve.')
    expect(screen.getByText('Résultat indicatif, pas une preuve')).toBeInTheDocument()
    expect(screen.getByTestId('sha-serveur')).toBeInTheDocument()
  })
  it('incertain (copie recadrée) : « Attribution impossible ou incertaine », personne n’est désigné', async () => {
    const r = await analyse('SYNTHETIQUE recadree')
    expect(screen.getByTestId('attribution-incertaine').textContent).toContain('Attribution impossible ou incertaine')
    expect(r.querySelector('table')).toBeNull()
    expect(r.textContent).not.toContain('Spécialiste B')
  })
  it('impossible : même affichage, aucune liste', async () => {
    await analyse('SYNTHETIQUE')
    expect(screen.getByTestId('attribution-incertaine')).toBeInTheDocument()
    expect(screen.queryByRole('table')).toBeNull()
  })
})
