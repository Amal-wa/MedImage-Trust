import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { loginAs, recordRequests, renderAt } from './helpers'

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

describe('T-SEC10 administration : rôles incompatibles refusés côté PWA', () => {
  it('écran administration : comptes et paramètres, sans image, clé ni journal', async () => {
    await loginAs('admin')
    const { container } = renderAt('/administration')
    expect(await screen.findByRole('heading', { name: 'Comptes et rôles' })).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
    expect(container.textContent).not.toMatch(/Journal d’audit|Registre des clés/)
  })
})
