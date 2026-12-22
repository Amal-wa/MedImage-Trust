import { screen } from '@testing-library/react'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { XSS_LABEL } from '../../src/mocks/apiHandlers'
import { loginAs, renderAt } from './helpers'

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    return statSync(p).isDirectory() ? files(p) : /\.tsx?$/.test(n) ? [p] : []
  })
}

describe('T-SEC-W01 T-SEC-D02 valeurs DICOM affichées comme texte, jamais comme HTML', () => {
  it('émetteur et description « <script>alert(1)</script> » affichés littéralement, sans exécution', async () => {
    const alert = vi.spyOn(window, 'alert').mockImplementation(() => {})
    await loginAs('specialiste')
    const { container } = renderAt('/reception')
    const cells = await screen.findAllByTestId('libelle')
    expect(cells.map((c) => c.textContent)).toContain(XSS_LABEL)
    expect(screen.getAllByTestId('emetteur').map((c) => c.textContent)).toContain(XSS_LABEL)
    expect(container.querySelector('script')).toBeNull()
    expect(alert).not.toHaveBeenCalled()
  })

  it('code source : aucun dangerouslySetInnerHTML, innerHTML, outerHTML ni insertAdjacentHTML', () => {
    for (const f of files(join(process.cwd(), 'src'))) {
      const s = readFileSync(f, 'utf8')
      expect(s, f).not.toMatch(/dangerouslySetInnerHTML|\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write\(/)
    }
  })

  it('la configuration ESLint interdit dangerouslySetInnerHTML (react/no-danger)', () => {
    const cfg = readFileSync(join(process.cwd(), 'eslint.config.js'), 'utf8')
    expect(cfg).toContain("'react/no-danger': 'error'")
  })
})
