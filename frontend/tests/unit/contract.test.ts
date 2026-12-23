import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const root = process.cwd()
const yaml = readFileSync(join(root, 'openapi/medimage.yaml'), 'utf8')
const paths = [...yaml.matchAll(/^ {2}(\/[^:\s]*):\s*$/gm)].map((m) => m[1] ?? '')

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    if (statSync(p).isDirectory()) return n === 'mocks' ? [] : sources(p)
    return /\.tsx?$/.test(n) ? [p] : []
  })
}

/** Chemins d'API cités dans le code (littéraux '/…' et gabarits apiPath`/…${x}…`), paramètres normalisés. */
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

const norm = (p: string) => p.replace(/\{[^}]*\}/g, '{}')

describe('Contrat : aucun endpoint utilisé par la PWA hors de openapi/medimage.yaml', () => {
  it('chaque chemin appelé existe dans le contrat', () => {
    const contract = new Set(paths.map(norm))
    const used = usedPaths()
    expect(used.length).toBeGreaterThan(15)
    for (const p of used) expect(contract, `absent du contrat : ${p}`).toContain(norm(p))
  })
  it('les mocks n’exposent que des chemins du contrat', () => {
    const s = readFileSync(join(root, 'src/mocks/apiHandlers.ts'), 'utf8')
    const contract = new Set(paths.map(norm))
    for (const m of s.matchAll(/http\.\w+\(u\('([^']+)'\)/g)) {
      expect(contract, `mock hors contrat : ${m[1]}`).toContain((m[1] ?? '').replace(/:[A-Za-z]+/g, '{}'))
    }
  })
  it('chemins servis par l’hôte iam : appelés et simulés sur cet hôte, et seulement eux', () => {
    const hosted = paths.filter((p) => new RegExp(`^ {2}${p.replace(/[{}/]/g, '\\$&')}:\\s*\\r?\\n {4}servers:\\s*\\r?\\n {6}- url: https://iam\\.`, 'm').test(yaml))
    expect(hosted.map(norm).sort()).toEqual([
      '/activation/debut', '/activation/fin', '/admin/comptes', '/admin/comptes/{}', '/admin/comptes/{}/activation',
      '/admin/comptes/{}/second-facteur',
    ])
    const s = readFileSync(join(root, 'src/mocks/iamHandlers.ts'), 'utf8')
    const mocked = [...s.matchAll(/http\.\w+\(`\$\{iamOrigin\}(\/(?:admin|activation)[^`]*)`/g)].map((m) => (m[1] ?? '').replace(/:[A-Za-z]+/g, '{}'))
    expect([...new Set(mocked)].sort()).toEqual(hosted.map(norm).sort())
    expect(readFileSync(join(root, 'src/mocks/apiHandlers.ts'), 'utf8')).not.toContain('/admin/comptes')
  })
  it('aucune route vers un original (SEC-F05)', () => {
    expect(paths.join('\n')).not.toMatch(/original/i)
  })
})
