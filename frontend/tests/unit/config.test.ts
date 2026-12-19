import { afterEach, describe, expect, it, vi } from 'vitest'
import { getConfig } from '../../src/config'
import { loadEtablissements, parseEtablissements } from '../../src/config/etablissements'

afterEach(() => {
  vi.unstubAllEnvs()
})

describe('T-SEC-W01 F-L9 origines api et iam en https hors du mode mock', () => {
  it('origine configurée en https : acceptée', () => {
    expect(getConfig().apiOrigin).toMatch(/^https:\/\//)
    expect(getConfig().iamOrigin).toMatch(/^https:\/\//)
  })
  it('origine configurée en http : refusée', () => {
    vi.stubEnv('VITE_API_ORIGIN', 'http://api.medimage.localhost')
    expect(() => getConfig()).toThrow(/https/)
  })
  it('origine déduite de l’hôte : toujours https, même si la page est en http', () => {
    vi.stubEnv('VITE_API_ORIGIN', '')
    vi.stubEnv('VITE_IAM_ORIGIN', '')
    expect(window.location.protocol).toBe('http:')
    expect(getConfig().apiOrigin).toMatch(/^https:\/\/api\./)
    expect(getConfig().iamOrigin).toMatch(/^https:\/\/iam\./)
  })
})

describe('F-L8 établissements par environnement', () => {
  const ok = [{ id: '11111111-1111-4111-8111-111111111111', libelle: 'Hôpital H1' }]

  it('build de test : liste synthétique du dépôt', async () => {
    const list = await loadEtablissements()
    expect(list.length).toBeGreaterThan(0)
    expect(list.every((e) => e.libelle.includes('synthétique'))).toBe(true)
  })
  it('liste valide acceptée', () => {
    expect(parseEtablissements(ok)).toEqual(ok)
  })
  it('liste invalide refusée : vide, pas un tableau, UUID mal formé ou en double, libellé vide ou trop long', () => {
    const bad: unknown[] = [
      [],
      {},
      null,
      [{ id: 'pas-un-uuid', libelle: 'x' }],
      [{ id: '11111111-1111-4111-8111-11111111111A', libelle: 'x' }],
      [ok[0], ok[0]],
      [{ id: ok[0]!.id, libelle: '  ' }],
      [{ id: ok[0]!.id, libelle: 'x'.repeat(121) }],
      [{ id: ok[0]!.id, libelle: 'a\u0000b' }],
    ]
    for (const b of bad) expect(() => parseEtablissements(b)).toThrow()
  })
})
