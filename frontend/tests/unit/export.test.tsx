import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { IDS } from '../../src/mocks/apiHandlers'
import { loginAs, recordRequests, renderAt } from './helpers'

async function choose(image: string) {
  await userEvent.selectOptions(await screen.findByLabelText('Image'), image)
  await screen.findByRole('option', { name: /Laboratoire L1/ })
  await userEvent.selectOptions(screen.getByLabelText('Laboratoire'), IDS.destLabo)
  await screen.findByRole('option', { name: /P-01/ })
  await userEvent.selectOptions(screen.getByLabelText('Protocole'), IDS.protoAvecJeton)
}

describe('T-SEC-M05 export de recherche : attestation « aucun identifiant incrusté » obligatoire', () => {
  it('sans attestation, l’export est bloqué ; avec, il part', async () => {
    await loginAs('clinicien')
    const seen = recordRequests()
    renderAt('/export-recherche')
    await screen.findByRole('option', { name: /^DX 2048 × 2048, importée le/ })
    await choose(IDS.imgMarquable)
    expect(await screen.findByText('Aperçu non diagnostique')).toBeInTheDocument()
    const submit = screen.getByRole('button', { name: 'Exporter vers le laboratoire' })
    expect(submit).toBeDisabled()
    expect(screen.getByTestId('attestation-requise')).toBeInTheDocument()
    await userEvent.click(submit)
    expect(seen.filter((s) => s.url.endsWith('/exports-recherche'))).toHaveLength(0)
    await userEvent.click(screen.getByLabelText(/aucun identifiant n’est incrusté/))
    expect(submit).toBeEnabled()
    await userEvent.click(submit)
    expect((await screen.findByTestId('emission-result')).textContent).toContain('Émise')
  })
})

describe('T-SEC-D06 T-SEC-D08 export de recherche d’une image non marquable : désactivé avec explication', () => {
  it('RM05 AC09 explication affichée, bouton désactivé, aucune attestation proposée', async () => {
    await loginAs('clinicien')
    renderAt('/export-recherche')
    await screen.findByRole('option', { name: /^MR 256 × 256, importée le/ })
    await choose(IDS.imgNonMarquable)
    const why = await screen.findByTestId('export-desactive')
    expect(why.textContent).toContain('mode dégradé est réservé au flux clinique')
    expect(screen.getByRole('button', { name: 'Exporter vers le laboratoire' })).toBeDisabled()
    expect(screen.queryByLabelText(/aucun identifiant n’est incrusté/)).toBeNull()
  })
})
