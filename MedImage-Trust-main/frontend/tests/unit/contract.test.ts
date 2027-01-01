import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { connu, contractPaths, memeChemin } from './contractPaths'

const root = process.cwd()
const yaml = readFileSync(join(root, 'openapi/medimage.yaml'), 'utf8')
const contract = contractPaths(yaml)
const paths = contract.map((c) => c.chemin)

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    if (statSync(p).isDirectory()) return n === 'mocks' ? [] : sources(p)
    return /\.tsx?$/.test(n) ? [p] : []
  })
}

/** Chemins d'API cités dans le code (littéraux '/…' et gabarits apiPath`/…${x}…`), paramètres notés `{}`. */
function usedPaths(): string[] {
  const out = new Set<string>()
  for (const f of sources(join(root, 'src'))) {
    const s = readFileSync(f, 'utf8')
    for (const m of s.matchAll(/apiPath`([^`]+)`/g)) out.add((m[1] ?? '').replace(/\$\{[^}]+\}/g, '{}'))
    for (const m of s.matchAll(/(?:apiJson|apiFetch|apiBlob|uploadDicom|useApi|usePages)(?:<[^>]*>)?\(\s*'([^']+)'/g)) out.add(m[1] ?? '')
    for (const m of s.matchAll(/activationPost\('([^']+)'/g)) out.add(m[1] ?? '')
    for (const m of s.matchAll(/useApi<[^>]*>\(`([^`]+)`\)/g)) out.add((m[1] ?? '').replace(/\$\{[^}]+\}/g, ''))
  }
  return [...out].map((p) => p.split('?')[0] ?? p)
}

describe('Contrat : aucun endpoint utilisé par la PWA hors de openapi/medimage.yaml', () => {
  it('chaque chemin appelé existe dans le contrat', () => {
    const used = usedPaths()
    expect(used.length).toBeGreaterThan(15)
    for (const p of used) expect(connu(paths, p), `absent du contrat : ${p}`).toBe(true)
  })
  it('les mocks n’exposent que des chemins du contrat', () => {
    const s = readFileSync(join(root, 'src/mocks/apiHandlers.ts'), 'utf8')
    const mocked = [...s.matchAll(/http\.\w+\(u\('([^']+)'\)/g)].map((m) => m[1] ?? '')
    expect(mocked.length).toBeGreaterThan(15)
    for (const p of mocked) expect(connu(paths, p), `mock hors contrat : ${p}`).toBe(true)
  })
  it('chemins servis par l’hôte iam : appelés et simulés sur cet hôte, et seulement eux', () => {
    const hosted = contract.filter((c) => c.serveur?.startsWith('https://iam.')).map((c) => c.chemin)
    expect([...hosted].sort()).toEqual([
      '/activation/debut', '/activation/fin', '/admin/comptes', '/admin/comptes/{compteId}', '/admin/comptes/{compteId}/activation',
      '/admin/comptes/{compteId}/mot-de-passe', '/admin/comptes/{compteId}/second-facteur',
    ])
    const s = readFileSync(join(root, 'src/mocks/iamHandlers.ts'), 'utf8')
    const mocked = [...s.matchAll(/http\.\w+\(`\$\{iamOrigin\}(\/(?:admin|activation)[^`]*)`/g)].map((m) => m[1] ?? '')
    for (const p of mocked) expect(connu(hosted, p), `simulé sans être au contrat : ${p}`).toBe(true)
    for (const p of hosted) expect(connu(mocked, p), `au contrat sans être simulé : ${p}`).toBe(true)
    expect(readFileSync(join(root, 'src/mocks/apiHandlers.ts'), 'utf8')).not.toContain('/admin/comptes')
  })
  it('aucune route vers un original (SEC-F05)', () => {
    expect(paths.join('\n')).not.toMatch(/original/i)
  })
})

describe('Comparaison des chemins, segment par segment', () => {
  it('accepte les trois écritures d’un paramètre', () => {
    for (const p of ['/admin/comptes/{id}/activation', '/admin/comptes/:id/activation', '/admin/comptes/{}/activation']) {
      expect(memeChemin('/admin/comptes/{id}/activation', p)).toBe(true)
    }
  })
  it('refuse un chemin piégé : aucun caractère n’a de sens particulier', () => {
    const vrai = '/admin/comptes/{id}/activation'
    // Chaque métacaractère d'une expression régulière, barre oblique inverse comprise.
    for (const c of ['\\', '.', '*', '+', '?', '^', '$', '(', ')', '[', ']', '{', '}', '|', '/', '-']) {
      for (const p of [vrai + c, c + vrai, vrai.replace('comptes', `compte${c}`), vrai.replace('comptes', `comptes${c}`),
        vrai.replace('{id}', `{id${c}}`), vrai.replace('{id}', c)]) {
        expect(memeChemin(vrai, p), p).toBe(false)
        expect(memeChemin(p, vrai), p).toBe(false)
      }
      const litteral = `/a${c}b/c`
      expect(memeChemin(litteral, litteral)).toBe(true)
      expect(memeChemin(litteral, '/aab/c')).toBe(false)
      expect(memeChemin(litteral, '/axb/c')).toBe(false)
    }
    for (const p of ['/admin\\/comptes/{id}/activation', '/admin/.*/{id}/activation', '/admin/comptes/\\{id\\}/activation',
      '/admin/comptes/x/activation', '/admin/comptes/activation', '/admin/comptes/{id}/{x}', '/ADMIN/comptes/{id}/activation', '']) {
      expect(memeChemin(vrai, p), p).toBe(false)
      expect(connu(paths, p), p).toBe(false)
    }
  })
  it('lit l’hôte du seul chemin concerné, avec des fins de ligne LF ou CRLF', () => {
    const lignes = ['paths:', '  /a\\{x}:', '    servers:', '      - url: https://iam.exemple.test', '    get:', '  /b:', '    get:', '      servers:',
      '      - url: https://iam.exemple.test']
    for (const fin of ['\n', '\r\n']) {
      expect(contractPaths(lignes.join(fin))).toEqual([
        { chemin: '/a\\{x}', serveur: 'https://iam.exemple.test' }, { chemin: '/b', serveur: null },
      ])
    }
  })
})
