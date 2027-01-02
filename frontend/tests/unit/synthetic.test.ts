import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    if (['node_modules', 'dist', 'dist-mock', 'playwright-report', 'test-results'].includes(n)) return []
    return statSync(p).isDirectory() ? files(p) : [p]
  })
}

describe('T-SEC-P02 données synthétiques uniquement', () => {
  const all = files(process.cwd())
  it('aucun fichier DICOM ni image médicale dans le frontend', () => {
  // Les quatre icônes de l'application, et elles seules : toute autre image fait échouer ce test.
    const icones = ['icone-180.png', 'icone-192.png', 'icone-512.png', 'icone-maskable-512.png']
      .map((nom) => join(process.cwd(), 'public', nom))
    expect(all.filter((f) => /\.(dcm|dicom|nii|jpg|jpeg|png)$/i.test(f)).sort()).toEqual(icones)
  })
  it('les données des mocks sont marquées synthétiques et sans attribut patient', () => {
    for (const f of all.filter((x) => x.includes('mocks') && /\.ts$/.test(x))) {
      const s = readFileSync(f, 'utf8')
      expect(s, f).not.toMatch(/PatientName|PatientID|PatientBirthDate|\(0010,/i)
    }
    expect(readFileSync(join(process.cwd(), 'src/mocks/apiHandlers.ts'), 'utf8')).toMatch(/synthétique/i)
  })
})

describe('T-SEC-P01 aucun attribut DICOM ni nom de patient dans les messages affichés', () => {
  it('messages génériques fixes', async () => {
    const { GENERIC_MESSAGES } = await import('../../src/api/errors')
    for (const m of Object.values(GENERIC_MESSAGES)) expect(m).not.toMatch(/Patient|\(00|DICOM tag/i)
  })
})
