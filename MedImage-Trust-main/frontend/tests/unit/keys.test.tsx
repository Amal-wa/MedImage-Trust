import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { keyFingerprint } from '../../src/screens/Keys'
import { loginAs, recordRequests, renderAt } from './helpers'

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
    const table = await screen.findByRole('table', { name: 'Clés publiques de l’établissement' })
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

describe('CU17 nouvelle clé et révocation : aucune clé envoyée, motif fermé, date du serveur', () => {
  async function open() {
    await loginAs('securite')
    const seen = recordRequests()
    renderAt('/cles')
    await screen.findByRole('table', { name: 'Clés publiques de l’établissement' })
    return seen
  }
  const row = (kid: string, usage: RegExp) =>
    screen.getAllByRole('row').find((r) => within(r).queryByText(kid) !== null && usage.test(r.textContent ?? ''))!
  const writes = (seen: ReturnType<typeof recordRequests>) => seen.filter((s) => s.method === 'POST' && s.url.includes('/cles'))

  it('aucun champ de saisie de clé ; une clé active : pas de bouton de création', async () => {
    await open()
    expect(screen.queryByRole('textbox')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Créer une clé' })).toBeNull()
  })
  it('renouvellement : confirmé, sans corps, avec rappel de l’export hors ligne', async () => {
    const seen = await open()
    await userEvent.click(within(row('1002', /Signature/)).getByRole('button', { name: 'Renouveler' }))
    expect(writes(seen)).toHaveLength(0)
    await userEvent.click(screen.getByRole('button', { name: 'Confirmer le renouvellement' }))
    expect(await screen.findByText('Clé 1003 créée et active')).toBeInTheDocument()
    expect(screen.getByText(/nouvel export hors ligne/)).toBeInTheDocument()
    await waitFor(() => expect(row('1003', /Signature.*active/)).toBeDefined())
    expect(row('1002', /Signature/).textContent).toContain('remplacée')
    expect(writes(seen).map((s) => new URL(s.url).pathname)).toEqual(['/api/cles/1002/renouvellement'])
  })
  it('révocation : motif exigé ; puis plus de clé active, et création d’une nouvelle clé', async () => {
    const seen = await open()
    await userEvent.click(within(row('1002', /Signature/)).getByRole('button', { name: 'Révoquer' }))
    await userEvent.click(screen.getByRole('button', { name: 'Confirmer la révocation' }))
    expect(screen.getByText('Choisissez un motif.')).toBeInTheDocument()
    expect(writes(seen)).toHaveLength(0)
    await userEvent.selectOptions(screen.getByLabelText('Motif'), 'compromission')
    await userEvent.click(screen.getByRole('button', { name: 'Confirmer la révocation' }))
    expect(await screen.findByText('Aucune clé active')).toBeInTheDocument()
    expect(row('1002', /Signature/).textContent).toContain('clé peut-être connue d’un tiers')
    await userEvent.click(screen.getByRole('button', { name: 'Créer une clé' }))
    expect(await screen.findByText('Clé 1003 créée et active')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByText('Aucune clé active')).toBeNull())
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
