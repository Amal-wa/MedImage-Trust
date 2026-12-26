import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { http, HttpResponse } from 'msw'
import { cfg, loginAs, recordRequests, renderAt, server } from './helpers'

describe('T-SEC10 alertes et journal en lecture seule', () => {
  for (const path of ['/alertes', '/journal']) {
    it(`${path} : aucune requête d’écriture`, async () => {
      await loginAs('securite')
      const seen = recordRequests()
      renderAt(path)
      await screen.findByRole('table')
      for (const b of within(screen.getByRole('main')).getAllByRole('button')) if (!(b as HTMLButtonElement).disabled) await userEvent.click(b)
      await waitFor(() => expect(seen.length).toBeGreaterThan(0))
      // POST /journal/verification recalcule la chaîne sans rien écrire (contrat) ; aucune autre méthode d'écriture.
      const writes = seen.filter((s) => !['GET', 'HEAD'].includes(s.method) && !s.url.endsWith('/journal/verification'))
      expect(writes).toEqual([])
    })
  }
  it('vérification de la chaîne du journal : résultat affiché', async () => {
    await loginAs('securite')
    renderAt('/journal')
    await userEvent.click(await screen.findByRole('button', { name: /Vérifier l’intégrité de la chaîne/ }))
    expect(await screen.findByText('Chaîne intègre')).toBeInTheDocument()
  })
})

describe('CU10 journal et alertes : pagination par curseur, filtres', () => {
  it('journal : la page suivante part du numéro rendu par le serveur', async () => {
    const ligne = (n: number) => ({ id: String(n), horodatage: '2026-12-03T08:00:00Z', type: 'AUTH_FAILURE', resultat: 'refus' })
    server.use(
      http.get(`${cfg.apiOrigin}/api/journal`, ({ request }) =>
        new URL(request.url).searchParams.get('curseur') === '11'
          ? HttpResponse.json({ elements: [ligne(10)] })
          : HttpResponse.json({ elements: [ligne(12), ligne(11)], suivant: '11' }),
      ),
    )
    await loginAs('securite')
    renderAt('/journal')
    await userEvent.click(await screen.findByRole('button', { name: 'Afficher plus d’événements' }))
    expect(await screen.findByRole('cell', { name: '10' })).toBeInTheDocument()
    expect(screen.getAllByRole('row')).toHaveLength(4)
    expect(screen.queryByRole('button', { name: 'Afficher plus d’événements' })).toBeNull()
  })
  it('journal : filtre par corrélation ; valeur mal formée refusée sans requête', async () => {
    await loginAs('securite')
    renderAt('/journal')
    await screen.findByRole('table')
    const seen = recordRequests()
    await userEvent.type(screen.getByLabelText('Corrélation'), 'corr j1&type=x')
    await userEvent.click(screen.getByRole('button', { name: 'Filtrer' }))
    expect(screen.getByText(/Corrélation : lettres/)).toBeInTheDocument()
    expect(seen).toEqual([])
    await userEvent.clear(screen.getByLabelText('Corrélation'))
    await userEvent.type(screen.getByLabelText('Corrélation'), 'corr-j2')
    await userEvent.click(screen.getByRole('button', { name: 'Filtrer' }))
    expect(await screen.findByRole('cell', { name: 'AUTH_FAILURE' })).toBeInTheDocument()
    await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(3))
    expect(seen.map((s) => new URL(s.url).search)).toContain('?correlation=corr-j2')
  })
  it('alertes : répétitions du même cas et dernière date ; tiret pour une règle qui ne les compte pas', async () => {
    await loginAs('securite')
    renderAt('/alertes')
    const comptee = (await screen.findByRole('cell', { name: /^A1 — / })).closest('tr')!
    expect(comptee.textContent).toMatch(/7, la dernière le 03\/12\/2026/)
    const autre = screen.getByRole('cell', { name: /^DEGRADED_EMISSION — / }).closest('tr')!
    expect(autre.textContent).not.toContain('la dernière le')
  })

  it('alertes : filtre par règle, puis règle sans alerte', async () => {
    await loginAs('securite')
    renderAt('/alertes')
    await screen.findByRole('table')
    await userEvent.selectOptions(screen.getByLabelText('Règle'), 'A1')
    await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(2))
    await userEvent.selectOptions(screen.getByLabelText('Règle'), 'A7')
    expect(await screen.findByText('Aucune alerte.')).toBeInTheDocument()
  })
})

describe('T-SEC10 administration : rôles incompatibles refusés côté PWA', () => {
  it('écran administration : comptes et paramètres, sans image, clé ni journal', async () => {
    await loginAs('admin')
    const { container } = renderAt('/administration')
    expect(await screen.findByRole('heading', { name: 'Comptes et rôles' })).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
    expect(container.textContent).not.toMatch(/Journal d’audit|Registre des clés/)
  })
})
