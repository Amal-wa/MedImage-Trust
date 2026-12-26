import { render, screen } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { apiJson, poll } from '../../src/api/client'
import { ApiError, parseRetryAfter } from '../../src/api/errors'
import { ErrorNotice } from '../../src/ui/ErrorNotice'
import { delai } from '../../src/ui/RetryAfter'
import { cfg, loginAs, server } from './helpers'

const LEAK = 'PatientName=DUPONT^JEAN /var/lib/medimage/archive at tn.medimagetrust.Foo.bar(Foo.java:42)'

function leakyProblem(status: number, extra: Record<string, string> = {}) {
  return HttpResponse.json(
    { type: 'about:blank', title: LEAK, detail: LEAK, status, correlationId: 'corr-1234', trace: LEAK },
    { status, headers: { 'Content-Type': 'application/problem+json', ...extra } },
  )
}

async function errorOf(status: number, extra: Record<string, string> = {}): Promise<ApiError> {
  server.use(http.get(`${cfg.apiOrigin}/api/images`, () => leakyProblem(status, extra)))
  try {
    await apiJson('/images')
  } catch (e) {
    return e as ApiError
  }
  throw new Error('pas d’erreur')
}

describe('T-SEC07 T-SEC-P01 erreurs RFC 9457 : message générique et identifiant de corrélation', () => {
  it('n’affiche ni titre, ni détail, ni trace, ni chemin, ni attribut DICOM du serveur', async () => {
    await loginAs('clinicien')
    const e = await errorOf(500)
    const { container } = render(<ErrorNotice error={e} />)
    expect(container.textContent).toContain('Une erreur est survenue côté serveur.')
    expect(screen.getByTestId('correlation-id').textContent).toBe('corr-1234')
    for (const bad of ['DUPONT', 'PatientName', '/var/lib', 'Foo.java', 'tn.medimagetrust']) {
      expect(container.textContent).not.toContain(bad)
    }
  })

  it('identifiant de corrélation non conforme : non affiché', () => {
    const e = new ApiError('server', { status: 500, correlationId: '<img src=x onerror=alert(1)>' })
    const { container } = render(<ErrorNotice error={e} />)
    expect(container.querySelector('img')).toBeNull()
    expect(screen.queryByTestId('correlation-id')).toBeNull()
  })

  it('erreur inconnue (exception JavaScript) : message générique, jamais son texte', () => {
    const { container } = render(<ErrorNotice error={new Error(LEAK)} />)
    expect(container.textContent).not.toContain('DUPONT')
    expect(container.textContent).toContain('Une erreur inattendue est survenue.')
  })
})

describe('T-SEC03 ressource interdite et ressource inexistante : même traitement', () => {
  it('403 et 404 donnent la même erreur et le même affichage', async () => {
    await loginAs('clinicien')
    const e403 = await errorOf(403)
    const e404 = await errorOf(404)
    expect(e403.kind).toBe('not_found')
    expect(e404.kind).toBe('not_found')
    const a = render(<ErrorNotice error={new ApiError(e403.kind)} />).container.innerHTML
    const b = render(<ErrorNotice error={new ApiError(e404.kind)} />).container.innerHTML
    expect(a).toBe(b)
  })
})

describe('T-SEC08 saturation : 429 et 503 avec Retry-After', () => {
  it('lit Retry-After (secondes ou date HTTP) et affiche le délai', async () => {
    await loginAs('clinicien')
    const e = await errorOf(429, { 'Retry-After': '7' })
    expect(e.kind).toBe('busy')
    expect(e.retryAfter).toBe(7)
    render(<ErrorNotice error={e} />)
    expect(screen.getByTestId('retry-after').textContent).toBe('Réessayez dans 7 s.')
    const e503 = await errorOf(503, { 'Retry-After': '30' })
    expect(e503.retryAfter).toBe(30)
  })
  it('date HTTP et valeurs invalides', () => {
    const now = Date.parse('2026-12-08T10:00:00Z')
    expect(parseRetryAfter('Tue, 08 Dec 2026 10:00:20 GMT', now)).toBe(20)
    expect(parseRetryAfter('abc', now)).toBeUndefined()
    expect(parseRetryAfter('99999999', now)).toBe(3600)
  })
})

describe('T-SEC08 limite du compte et quota d’import', () => {
  const limite = (type: string, attente: string) =>
    HttpResponse.json({ type, title: 'x', status: 429, correlationId: 'corr-429' }, {
      status: 429, headers: { 'Content-Type': 'application/problem+json', 'Retry-After': attente },
    })
  const lue = async (type: string, attente: string) => {
    server.use(http.get(`${cfg.apiOrigin}/api/images`, () => limite(type, attente)))
    return (await apiJson('/images').catch((x: unknown) => x)) as ApiError
  }

  it('message propre à chaque cas, délai affiché en entier', async () => {
    await loginAs('clinicien')
    const debit = await lue('urn:medimage:problem:rate-limited', '42')
    expect(debit.kind).toBe('rate_limited')
    render(<ErrorNotice error={debit} />)
    expect(screen.getByText(/trop de demandes/)).toBeInTheDocument()
    expect(screen.getByTestId('retry-after').textContent).toBe('Réessayez dans 42 s.')
  })
  it('quota : jusqu’au lendemain, plus loin que la borne d’une heure', async () => {
    await loginAs('clinicien')
    const quota = await lue('urn:medimage:problem:import-quota-exceeded', '40000')
    expect(quota.kind).toBe('import_quota')
    expect(quota.retryAfter).toBe(40_000)
    render(<ErrorNotice error={quota} />)
    expect(screen.getByText(/quota d’import de la journée/)).toBeInTheDocument()
    expect(screen.getByTestId('retry-after').textContent).toBe('Réessayez dans 11 h 7 min.')
    expect((await lue('urn:medimage:problem:import-quota-exceeded', '999999')).retryAfter).toBe(86_400)
  })
  it('délai écrit en minutes ou en heures, arrondi vers le haut', () => {
    expect([1, 119, 120, 121, 3540, 3541, 7200, 86_400].map(delai)).toEqual(['1 s', '119 s', '2 min', '3 min', '59 min', '1 h', '2 h', '24 h'])
  })
  it('suivi d’un traitement : une lecture limitée fait attendre, sans perdre le résultat', async () => {
    await loginAs('clinicien')
    let appels = 0
    server.use(http.get(`${cfg.apiOrigin}/api/images`, () => (++appels === 2 ? limite('urn:medimage:problem:rate-limited', '1') : HttpResponse.json({ n: appels }))))
    const vu = await poll<{ n: number }>('/images', (v) => v.n < 3, { intervalMs: 5, maxAttempts: 1000 })
    expect(vu.n).toBe(3)
  })
})

describe('T-SEC-R01 composant indisponible : message explicite', () => {
  it('panne réseau : « Service indisponible »', async () => {
    await loginAs('clinicien')
    server.use(http.get(`${cfg.apiOrigin}/api/images`, () => HttpResponse.error()))
    const e = (await apiJson("/images").catch((x: unknown) => x)) as ApiError
    expect(e.kind).toBe('network')
    const { container } = render(<ErrorNotice error={e} />)
    expect(container.textContent).toContain('Service indisponible')
  })
})
