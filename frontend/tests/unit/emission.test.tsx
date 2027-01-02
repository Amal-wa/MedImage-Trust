import { fireEvent, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { regleCopie } from '../../src/api/copieNonMarquee'
import { IDS, setMockParametre } from '../../src/mocks/apiHandlers'
import { cfg, loginAs, renderAt, server } from './helpers'

/** jsdom ne charge aucune image : l'affichage de l'aperçu est signalé à la main, puis la personne atteste. */
async function attester() {
  const caseAttestation = await screen.findByLabelText(/aucun texte n’y est visible/)
  expect(caseAttestation).toBeDisabled()
  fireEvent.load(await screen.findByAltText(/Aperçu de l’image à examiner/))
  await userEvent.click(caseAttestation)
}

async function chooseDest() {
  await screen.findByRole('option', { name: /Spécialiste B/ })
  await userEvent.selectOptions(screen.getByLabelText('Destinataire (spécialiste)'), IDS.destSpec)
}

describe('T-SEC-D08 émission clinique : mode dégradé avec avertissement explicite', () => {
  it('RM05 AC09 F09 image non marquable : avertissement, aperçu, attestation et confirmation obligatoires', async () => {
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
    expect(submit).toBeDisabled()
    await attester()
    expect(submit).toBeEnabled()
    await userEvent.click(submit)
    const result = await screen.findByTestId('emission-result')
    expect(result.textContent).toContain('mode dégradé')
    expect(result).toHaveAttribute('data-kind', 'avertissement')
    await waitFor(() =>
      expect(body).toEqual({
        imageId: IDS.imgNonMarquable, destinataireId: IDS.destSpec, modeDegradeAccepte: true, attestationAucunTexteVisible: true,
      }),
    )
  })

  it('texte incrusté, établissement qui l’autorise : raison obligatoire, prise dans une liste fermée, envoyée au serveur', async () => {
    await loginAs('clinicien')
    setMockParametre('texte_incruste', 'oui')
    let body: unknown = null
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'POST' && request.url.endsWith('/api/emissions')) body = await request.clone().json()
    })
    renderAt(`/emission?image=${IDS.imgTexteIncruste}`)
    await chooseDest()
    expect((await screen.findByTestId('avertissement-degrade')).textContent).toContain('identité du patient')
    await userEvent.click(screen.getByLabelText(/Je confirme l’émission en mode dégradé/))
    const submit = screen.getByRole('button', { name: 'Émettre en mode dégradé' })
    expect(submit).toBeDisabled()
    const raison = screen.getByLabelText('Raison de l’émission')
    expect([...raison.querySelectorAll('option')].map((o) => o.value)).toEqual(['', 'urgence', 'avis_diagnostique', 'continuite_soins'])
    await userEvent.selectOptions(raison, 'urgence')
    await userEvent.click(submit)
    expect((await screen.findByTestId('emission-result')).textContent).toContain('mode dégradé')
    await waitFor(() =>
      expect(body).toEqual({
        imageId: IDS.imgTexteIncruste, destinataireId: IDS.destSpec, modeDegradeAccepte: true, motifNonMarquee: 'urgence',
      }),
    )
  })

  it.each([
    ['unmarked-reason-required', /Indiquez la raison/],
    ['burned-in-forbidden', /n’autorise pas la copie non marquée de cette image/],
    ['attestation-required', /attestez qu’aucun texte n’y est visible/],
    ['unmarked-copy-forbidden', /Aucune copie non marquée n’est possible/],
  ])('refus du serveur « %s » : message explicite', async (type, message) => {
    await loginAs('clinicien')
    server.use(
      http.post(`${cfg.apiOrigin}/api/emissions`, () =>
        HttpResponse.json(
          { type: `urn:medimage:problem:${type}`, title: 'x', status: 409, correlationId: 'corr-texte' },
          { status: 409, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      ),
    )
    renderAt(`/emission?image=${IDS.imgNonMarquable}`)
    await chooseDest()
    await userEvent.click(await screen.findByLabelText(/Je confirme l’émission en mode dégradé/))
    await attester()
    expect(screen.queryByLabelText('Raison de l’émission')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre en mode dégradé' }))
    expect(await screen.findByText(message)).toBeInTheDocument()
  })

  it('RM05 AC09 image à overlay, réglage par défaut : aucune attestation proposée, raison demandée, refus du serveur affiché', async () => {
    await loginAs('clinicien')
    renderAt(`/emission?image=${IDS.imgOverlay}`)
    await chooseDest()
    expect((await screen.findByTestId('avertissement-degrade')).textContent).toContain('refusée, sauf si votre établissement l’autorise')
    expect(screen.queryByLabelText(/aucun texte n’y est visible/)).toBeNull()
    await userEvent.click(screen.getByLabelText(/Je confirme l’émission en mode dégradé/))
    await userEvent.selectOptions(screen.getByLabelText('Raison de l’émission'), 'urgence')
    await userEvent.click(screen.getByRole('button', { name: 'Émettre en mode dégradé' }))
    expect(await screen.findByText(/n’autorise pas la copie non marquée de cette image/)).toBeInTheDocument()
    expect(screen.queryByTestId('emission-result')).toBeNull()
  })

  it.each(['controle_copie_echec', 'profil_non_pris_en_charge', undefined])(
    'RM05 cause « %s » : aucune copie proposée, nouvel import conseillé', async (cause) => {
      await loginAs('clinicien')
      server.use(
        http.get(`${cfg.apiOrigin}/api/images/:id`, () =>
          HttpResponse.json({
            id: IDS.imgNonMarquable, etat: 'non_marquable', ...(cause ? { motifNonMarquable: cause } : {}), modalite: 'MR',
            lignes: 256, colonnes: 256, importeeLe: '2026-12-01T09:05:00Z', sha256: 'a'.repeat(64),
          }),
        ),
        http.get(`${cfg.apiOrigin}/api/images`, () =>
          HttpResponse.json({
            images: [{
              id: IDS.imgNonMarquable, etat: 'non_marquable', ...(cause ? { motifNonMarquable: cause } : {}), modalite: 'MR',
              lignes: 256, colonnes: 256, importeeLe: '2026-12-01T09:05:00Z', sha256: 'a'.repeat(64),
            }],
          }),
        ),
      )
      renderAt(`/emission?image=${IDS.imgNonMarquable}`)
      await chooseDest()
      expect((await screen.findByTestId('copie-interdite')).textContent).toContain('Importez de nouveau')
      expect(screen.queryByLabelText(/Je confirme l’émission en mode dégradé/)).toBeNull()
      expect(screen.getByRole('button', { name: /Émettre/ })).toBeDisabled()
    },
  )

  it('RM05 règle par cause : deux permises, quatre soumises au réglage, toute autre interdite', () => {
    const regles = Object.fromEntries(
      ['capacite_insuffisante', 'marquage_impossible', 'overlay_present', 'roi_insuffisante', 'roni_refusee', 'annotation_incrustee',
        'controle_copie_echec', 'profil_non_pris_en_charge', 'inconnue', 'toString', ''].map((c) => [c, regleCopie(c)]),
    )
    expect(regles).toEqual({
      capacite_insuffisante: 'permise', marquage_impossible: 'permise', overlay_present: 'reglage', roi_insuffisante: 'reglage',
      roni_refusee: 'reglage', annotation_incrustee: 'reglage', controle_copie_echec: 'interdite',
      profil_non_pris_en_charge: 'interdite', inconnue: 'interdite', toString: 'interdite', '': 'interdite',
    })
    expect(regleCopie(undefined)).toBe('interdite')
  })

  it('copie non marquée refusée par le destinataire : motif affiché, jamais présentée comme émise', async () => {
    await loginAs('clinicien')
    server.use(
      http.get(`${cfg.apiOrigin}/api/emissions/:id`, ({ params }) =>
        HttpResponse.json({
          id: params.id, imageId: IDS.imgNonMarquable, destinataireId: IDS.destSpec, flux: 'clinique', etat: 'annulee',
          motif: 'refusee_par_destinataire', creeeLe: '2026-12-22T10:00:00Z',
        }),
      ),
    )
    renderAt(`/emission?image=${IDS.imgNonMarquable}`)
    await chooseDest()
    await userEvent.click(await screen.findByLabelText(/Je confirme l’émission en mode dégradé/))
    await attester()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre en mode dégradé' }))
    const result = await screen.findByTestId('emission-result')
    expect(result).toHaveAttribute('data-kind', 'erreur')
    expect(result.textContent).toContain('refuse les copies non marquées')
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

  it('T-SEC08 émission refusée par la limite du compte : dit que la copie n’est pas partie, garde la saisie, repart au second essai', async () => {
    await loginAs('clinicien')
    server.use(
      http.post(`${cfg.apiOrigin}/api/emissions`, () =>
        HttpResponse.json(
          { type: 'urn:medimage:problem:rate-limited', title: 'x', status: 429, correlationId: 'corr-429' },
          { status: 429, headers: { 'Content-Type': 'application/problem+json', 'Retry-After': '9' } },
        ), { once: true }),
    )
    renderAt(`/emission?image=${IDS.imgMarquable}`)
    await chooseDest()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre la copie' }))
    expect((await screen.findByTestId('emission-limitee')).textContent).toContain('La copie n’est pas partie')
    expect(screen.getByTestId('retry-after').textContent).toBe('Réessayez dans 9 s.')
    expect(screen.queryByTestId('emission-result')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Émettre la copie' }))
    expect((await screen.findByTestId('emission-result')).textContent).toContain('Émise')
    expect(screen.queryByTestId('emission-limitee')).toBeNull()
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
