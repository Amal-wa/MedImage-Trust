import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { kindForProblem } from '../../src/api/errors'
import { addMockImages, IDS } from '../../src/mocks/apiHandlers'
import { cfg, loginAs, recordRequests, renderAt, server } from './helpers'

const lignes = () => within(screen.getByRole('table')).getAllByTestId('image-id').length

describe('Liste des images : page suivante par curseur', () => {
  it('toutes les images sont atteintes, sans doublon ; le bouton disparaît à la fin', async () => {
    await loginAs('clinicien')
    addMockImages(120) // 125 images : trois pages
    const seen = recordRequests()
    renderAt('/images')
    const plus = { name: 'Afficher plus d’images' }
    await userEvent.click(await screen.findByRole('button', plus))
    await waitFor(() => expect(lignes()).toBe(100))
    await userEvent.click(screen.getByRole('button', plus))
    await waitFor(() => expect(lignes()).toBe(125))
    expect(screen.queryByRole('button', plus)).toBeNull()
    const liens = screen.getAllByRole('link', { name: 'RONI' }).map((l) => l.getAttribute('href'))
    expect(new Set(liens).size).toBe(125)
    const curseurs = seen.filter((s) => new URL(s.url).pathname === '/api/images').map((s) => new URL(s.url).searchParams.get('curseur'))
    expect(curseurs[0]).toBeNull()
    expect(curseurs.slice(1).every((c) => /^[A-Za-z0-9_-]{32}$/.test(c ?? ''))).toBe(true)
  })

  it('page suivante en échec : les lignes lues restent, l’erreur s’affiche, un nouvel essai réussit', async () => {
    await loginAs('clinicien')
    addMockImages(60)
    renderAt('/images')
    const plus = await screen.findByRole('button', { name: 'Afficher plus d’images' })
    server.use(http.get(`${cfg.apiOrigin}/api/images`, () => new HttpResponse(null, { status: 500 }), { once: true }))
    await userEvent.click(plus)
    expect(await screen.findByText('Une erreur est survenue côté serveur.')).toBeInTheDocument()
    expect(lignes()).toBe(50)
    await userEvent.click(screen.getByRole('button', { name: 'Afficher plus d’images' }))
    await waitFor(() => expect(lignes()).toBe(65))
    expect(screen.queryByText('Une erreur est survenue côté serveur.')).toBeNull()
  })

  it('émission : une image d’une page suivante, demandée par l’adresse, est présélectionnée', async () => {
    await loginAs('clinicien')
    server.use(http.get(`${cfg.apiOrigin}/api/images`, () => HttpResponse.json({ images: [], suivant: 'A'.repeat(32) })))
    renderAt(`/emission?image=${IDS.imgMarquable}`)
    await waitFor(() => expect(screen.getByLabelText('Image')).toHaveValue(IDS.imgMarquable))
    expect(screen.getByRole('button', { name: 'Afficher plus d’images' })).toBeEnabled()
  })
})

describe('Problèmes précisés par leur type : liste fermée, statut contrôlé', () => {
  it('type connu avec le bon statut seulement', () => {
    const urn = (t: string) => `urn:medimage:problem:${t}`
    expect(kindForProblem(503, urn('service-not-configured'))).toBe('not_configured')
    expect(kindForProblem(409, urn('second-person-required'))).toBe('second_person_required')
    expect(kindForProblem(409, urn('degraded-mode-forbidden'))).toBe('degraded_forbidden')
    expect(kindForProblem(409, urn('recipient-limit'))).toBe('recipient_limit')
    expect(kindForProblem(500, urn('service-not-configured'))).toBe('server')
    expect(kindForProblem(503, 'about:blank')).toBe('busy')
    expect(kindForProblem(409, 'constructor')).toBe('conflict')
    expect(kindForProblem(409, undefined)).toBe('conflict')
  })
})
