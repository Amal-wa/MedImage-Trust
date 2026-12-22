import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { IDS } from '../../src/mocks/apiHandlers'
import { cfg, loginAs, renderAt, server } from './helpers'

async function chooseDest() {
  await screen.findByRole('option', { name: /Spécialiste B/ })
  await userEvent.selectOptions(screen.getByLabelText('Destinataire (spécialiste)'), IDS.destSpec)
}

describe('T-SEC-D08 émission clinique : mode dégradé avec avertissement explicite', () => {
  it('image non marquable : avertissement et confirmation obligatoires', async () => {
    await loginAs('clinicien')
    let body: unknown = null
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'POST' && request.url.endsWith('/api/emissions')) body = await request.clone().json()
    })
    renderAt(`/emission?image=${IDS.imgNonMarquable}`)
    await chooseDest()
    const warning = await screen.findByTestId('avertissement-degrade')
    expect(warning.textContent).toContain('sans aucune marque')
    const submit = screen.getByRole('button', { name: 'Émettre en mode dégradé' })
    expect(submit).toBeDisabled()
    await userEvent.click(screen.getByLabelText(/Je confirme l’émission en mode dégradé/))
    expect(submit).toBeEnabled()
    await userEvent.click(submit)
    const result = await screen.findByTestId('emission-result')
    expect(result.textContent).toContain('mode dégradé')
    expect(result).toHaveAttribute('data-kind', 'avertissement')
    await waitFor(() => expect(body).toEqual({ imageId: IDS.imgNonMarquable, destinataireId: IDS.destSpec, modeDegradeAccepte: true }))
  })

  it('établissement sans clé : message explicite, sans délai de nouvel essai', async () => {
    await loginAs('clinicien')
    server.use(
      http.post(`${cfg.apiOrigin}/api/emissions`, () =>
        HttpResponse.json(
          { type: 'urn:medimage:problem:service-not-configured', title: 'x', status: 503, correlationId: 'corr-cle' },
          { status: 503, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      ),
    )
    renderAt(`/emission?image=${IDS.imgMarquable}`)
    await chooseDest()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre la copie' }))
    expect(await screen.findByText(/Service non configuré/)).toBeInTheDocument()
    expect(screen.queryByTestId('retry-after')).toBeNull()
  })

  it('émission annulée : motif affiché, jamais présentée comme émise', async () => {
    await loginAs('clinicien')
    server.use(
      http.get(`${cfg.apiOrigin}/api/emissions/:id`, ({ params }) =>
        HttpResponse.json({
          id: params.id, imageId: IDS.imgMarquable, destinataireId: IDS.destSpec, flux: 'clinique', etat: 'annulee',
          motif: 'delai_depasse', creeeLe: '2026-12-22T10:00:00Z',
        }),
      ),
    )
    renderAt(`/emission?image=${IDS.imgMarquable}`)
    await chooseDest()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre la copie' }))
    const result = await screen.findByTestId('emission-result')
    expect(result).toHaveAttribute('data-kind', 'erreur')
    expect(result.textContent).toContain('Délai dépassé')
  })

  it('image marquable : pas d’avertissement, émission suivie jusqu’à « Émise »', async () => {
    await loginAs('clinicien')
    renderAt(`/emission?image=${IDS.imgMarquable}`)
    await chooseDest()
    expect(screen.queryByTestId('avertissement-degrade')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre la copie' }))
    expect((await screen.findByTestId('emission-result')).textContent).toContain('Émise')
  })

  it('T-SEC02 action critique : fenêtre de ré-authentification si auth_time > 5 min', async () => {
    await loginAs('clinicien.ancien')
    renderAt(`/emission?image=${IDS.imgMarquable}`)
    await chooseDest()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre la copie' }))
    expect(await screen.findByRole('heading', { name: 'Confirmez votre identité' })).toBeInTheDocument()
  })

  it('T-SEC08 émission refusée pour saturation : délai Retry-After affiché', async () => {
    await loginAs('clinicien')
    server.use(
      http.post(`${cfg.apiOrigin}/api/emissions`, () =>
        HttpResponse.json(
          { type: 'about:blank', title: 'x', status: 503, correlationId: 'corr-503' },
          { status: 503, headers: { 'Content-Type': 'application/problem+json', 'Retry-After': '12' } },
        ),
      ),
    )
    renderAt(`/emission?image=${IDS.imgMarquable}`)
    await chooseDest()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre la copie' }))
    expect((await screen.findByTestId('retry-after')).textContent).toBe('Réessayez dans 12 s.')
    expect(screen.getByTestId('correlation-id').textContent).toBe('corr-503')
  })
})
