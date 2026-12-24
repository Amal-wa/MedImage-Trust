import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { IDS } from '../../src/mocks/apiHandlers'
import { dicomFile, loginAs, recordRequests, renderAt } from './helpers'

const LONG = { timeout: 5000 }

const origine = () => screen.getByLabelText('Identifiant de l’image d’origine')

async function analyse(marker: string) {
  await loginAs('securite')
  renderAt('/analyse')
  await userEvent.type(origine(), IDS.imgMarquable)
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
    expect(screen.getByRole('columnheader', { name: 'Confiance (indicatif)' })).toBeInTheDocument()
    expect(r.textContent).toContain('Le niveau de confiance est indicatif : ce n’est pas une probabilité.')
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
  it('image d’origine obligatoire : rien n’est envoyé sans identifiant complet ; image inconnue : introuvable', async () => {
    await loginAs('securite')
    const seen = recordRequests()
    renderAt('/analyse')
    await userEvent.upload(screen.getByLabelText('Copie suspecte (DICOM)'), dicomFile('SYNTHETIQUE'))
    const bouton = screen.getByRole('button', { name: 'Analyser' })
    expect(bouton).toBeDisabled()
    await userEvent.type(origine(), IDS.imgMarquable.slice(0, -1))
    expect(bouton).toBeDisabled()
    expect(origine()).toHaveAttribute('aria-invalid', 'true')
    expect(seen.filter((s) => s.url.includes('/analyses'))).toHaveLength(0)
    await userEvent.clear(origine())
    await userEvent.type(origine(), '10000000-0000-4000-8000-0000000000ff')
    await userEvent.click(bouton)
    expect(await screen.findByText('Ressource introuvable.')).toBeInTheDocument()
    expect(seen.find((s) => s.url.includes('/analyses'))?.url).toMatch(/\/analyses\?imageId=10000000-0000-4000-8000-0000000000ff$/)
  })
})
