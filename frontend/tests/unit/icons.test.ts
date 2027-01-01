import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { APPLE_TOUCH_ICON, MANIFEST_ICONS } from '../../src/pwa/icons'
import { PRECACHE_GLOBS } from '../../src/sw/policy'

const PUBLIC = join(process.cwd(), 'public')
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]

/** Largeur et hauteur lues dans l'en-tête IHDR : octets 16 à 19 et 20 à 23, gros-boutiste. */
function pngSize(fichier: string): { width: number; height: number } {
  const b = readFileSync(join(PUBLIC, fichier))
  expect([...b.subarray(0, 8)]).toEqual(PNG_SIGNATURE)
  expect(b.toString('latin1', 12, 16)).toBe('IHDR')
  return { width: b.readUInt32BE(16), height: b.readUInt32BE(20) }
}

const PNG_ATTENDUS = [
  { fichier: 'icone-192.png', cote: 192 },
  { fichier: 'icone-512.png', cote: 512 },
  { fichier: 'icone-maskable-512.png', cote: 512 },
  { fichier: 'icone-180.png', cote: 180 },
]

describe('E10 icônes PNG de la PWA', () => {
  it.each(PNG_ATTENDUS)('$fichier existe dans public/ et mesure $cote×$cote (IHDR)', ({ fichier, cote }) => {
    expect(existsSync(join(PUBLIC, fichier))).toBe(true)
    expect(pngSize(fichier)).toEqual({ width: cote, height: cote })
  })

  it('le manifeste garde le SVG en tête et déclare les trois PNG avec sizes, type et purpose', () => {
    expect(MANIFEST_ICONS).toEqual([
      { src: '/icone.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
      { src: '/icone-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
      { src: '/icone-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
      { src: '/icone-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
    ])
  })

  it('chaque icône du manifeste existe dans public/ et son sizes correspond au fichier', () => {
    for (const icone of MANIFEST_ICONS) {
      const fichier = icone.src.replace(/^\//, '')
      expect(existsSync(join(PUBLIC, fichier)), fichier).toBe(true)
      if (icone.type === 'image/png') {
        const { width, height } = pngSize(fichier)
        expect(icone.sizes).toBe(`${width}x${height}`)
      }
    }
  })

  it('vite.config.ts prend ses icônes dans le module MANIFEST_ICONS', () => {
    const config = readFileSync(join(process.cwd(), 'vite.config.ts'), 'utf8')
    expect(config).toMatch(/import \{ MANIFEST_ICONS \} from '\.\/src\/pwa\/icons\.ts'/)
    expect(config).toMatch(/icons: MANIFEST_ICONS,/)
  })

  it('index.html garde le lien SVG puis déclare le PNG 192 et l’apple-touch-icon 180', () => {
    const html = readFileSync(join(process.cwd(), 'index.html'), 'utf8')
    const svg = html.indexOf('<link rel="icon" href="/icone.svg" type="image/svg+xml" />')
    const png = html.indexOf('<link rel="icon" href="/icone-192.png" type="image/png" />')
    const apple = html.indexOf(`<link rel="apple-touch-icon" href="${APPLE_TOUCH_ICON.src}" />`)
    expect(svg).toBeGreaterThan(-1)
    expect(png).toBeGreaterThan(svg)
    expect(apple).toBeGreaterThan(png)
    expect(pngSize(APPLE_TOUCH_ICON.src.replace(/^\//, ''))).toEqual({
      width: APPLE_TOUCH_ICON.size,
      height: APPLE_TOUCH_ICON.size,
    })
  })

  it('les PNG restent hors du précache (aucun motif d’image dans PRECACHE_GLOBS)', () => {
    expect(PRECACHE_GLOBS.join(' ')).not.toMatch(/png|svg|\*\*\/\*\.\*/)
  })
})
