import { screen, within } from '@testing-library/react'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { keyFingerprint } from '../../src/screens/Keys'
import { loginAs, renderAt } from './helpers'

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    return statSync(p).isDirectory() ? files(p) : [p]
  })
}

describe('T-SEC-K05 registre des clés : statut et révocation affichés ; actions sur les seules clés actives', () => {
  it('liste avec empreinte, statut « révoquée » et date', async () => {
    await loginAs('securite')
    renderAt('/cles')
    const table = await screen.findByRole('table', { name: 'Clés publiques des établissements' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows.length).toBeGreaterThan(1)
    const revoked = rows.find((r) => /Révoquée/i.test(r.textContent ?? ''))
    expect(revoked).toBeDefined()
    expect(within(revoked!).queryByRole('button')).toBeNull()
  })
  it('empreinte : SHA-256 de la clé de 32 octets, groupée par 4', async () => {
    const fp = await keyFingerprint('A'.repeat(43))
    expect(fp).toMatch(/^([0-9a-f]{4} ){15}[0-9a-f]{4}$/)
  })
})

describe('T-SEC-K04 la PWA ne manipule aucun matériel de clé secret', () => {
  it('aucun champ ni type de clé privée ou secrète dans le code ni dans le contrat', () => {
    const src = files(join(process.cwd(), 'src')).filter((f) => /\.tsx?$/.test(f) && !f.includes('mocks'))
    for (const f of src) expect(readFileSync(f, 'utf8'), f).not.toMatch(/clePrivee|privateKey|secretKey|K_tok|K_store|KEK/)
    const yaml = readFileSync(join(process.cwd(), 'openapi/medimage.yaml'), 'utf8')
    expect(yaml).not.toMatch(/clePrivee|privateKey|secretKey/)
  })
  it('le build de production ne contient ni mocks ni données de démonstration', () => {
    const dist = join(process.cwd(), 'dist')
    let js: string[] = []
    try {
      js = files(dist).filter((f) => f.endsWith('.js'))
    } catch {
      return // build absent : contrôlé par la CI après npm run build
    }
    for (const f of js) {
      expect(readFileSync(f, 'utf8'), f).not.toMatch(/Synthetique-2026|mockServiceWorker|setupWorker|DOSSIER-SYN/)
    }
  })
})
