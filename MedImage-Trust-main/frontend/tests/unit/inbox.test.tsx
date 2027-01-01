import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { IDS } from '../../src/mocks/apiHandlers'
import { liveObjectUrlCount } from '../../src/ui/objectUrls'
import { loginAs, recordRequests, renderAt } from './helpers'

describe('T-SEC-F05 consultation : aperçu non diagnostique et copie régénérée seulement', () => {
  it('aucun lien ni bouton vers l’original ; le téléchargement vise /copie', async () => {
    await loginAs('specialiste')
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    const seen = recordRequests()
    const { container } = renderAt(`/reception/${IDS.copieClinique}`)
    expect(await screen.findByText('Aperçu non diagnostique')).toBeInTheDocument()
    expect(container.textContent).not.toMatch(/original/i)
    for (const a of container.querySelectorAll('a')) expect(a.getAttribute('href') ?? '').not.toMatch(/original/i)
    await userEvent.click(screen.getByRole('button', { name: 'Télécharger la copie DICOM régénérée' }))
    await waitFor(() => expect(click).toHaveBeenCalledOnce())
    const dl = seen.filter((s) => s.url.includes('/reception/'))
    expect(dl.map((s) => new URL(s.url).pathname)).toContain(`/api/reception/${IDS.copieClinique}/copie`)
    expect(dl.every((s) => !/original/.test(s.url))).toBe(true)
  })

  it('copie d’un autre destinataire : traitée comme introuvable', async () => {
    await loginAs('specialiste')
    renderAt(`/reception/${IDS.copieRecherche}`)
    expect(await screen.findByText('Ressource introuvable.')).toBeInTheDocument()
  })
})

describe('T-SEC04 aperçus : jamais mis en cache, URL blob: révoquées', () => {
  it('requêtes d’aperçu en cache: no-store ; URL blob: révoquée au démontage', async () => {
    await loginAs('specialiste')
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
    const view = renderAt(`/reception/${IDS.copieClinique}`)
    await screen.findByRole('img', { name: 'Aperçu de la copie reçue' })
    const call = fetchSpy.mock.calls.find(([u]) => String(u).endsWith('/apercu'))
    expect(call?.[1]?.cache).toBe('no-store')
    expect(liveObjectUrlCount()).toBe(1)
    view.unmount()
    expect(liveObjectUrlCount()).toBe(0)
  })
})
