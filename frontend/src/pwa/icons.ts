/**
 * Icônes du manifeste de la PWA (écart E10) : le SVG en tête, puis des PNG pour les plateformes qui en demandent un à
 * l'installation. Tous les fichiers sont dans public/ et dérivent de public/icone.svg. Ils ne sont pas précachés
 * (PRECACHE_GLOBS ne retient aucune image).
 */
export interface ManifestIcon {
  src: string
  sizes: string
  type: string
  purpose: 'any' | 'maskable'
}

export const MANIFEST_ICONS: ManifestIcon[] = [
  { src: '/icone.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
  { src: '/icone-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
  { src: '/icone-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
  // Fond plein #0b5cad, motif réduit à 80 % et centré : zone de sécurité « maskable ».
  { src: '/icone-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
]

/** Icône iOS (apple-touch-icon), déclarée dans index.html et non dans le manifeste. */
export const APPLE_TOUCH_ICON = { src: '/icone-180.png', size: 180 } as const
