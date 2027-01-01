/** Lecture des chemins de `openapi/medimage.yaml` et comparaison segment par segment, sans expression régulière construite. */

export interface CheminDuContrat {
  chemin: string
  /** Hôte propre au chemin (`servers:` au niveau du chemin), ou null : hôte de l'api. */
  serveur: string | null
}

/** Chemins de la section `paths:`, dans l'ordre du fichier. */
export function contractPaths(yaml: string): CheminDuContrat[] {
  const lignes = yaml.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l).trimEnd())
  const out: CheminDuContrat[] = []
  lignes.forEach((ligne, i) => {
    if (!ligne.startsWith('  /') || !ligne.endsWith(':')) return
    const chemin = ligne.slice(2, -1)
    if (chemin.includes(' ') || chemin.includes(':')) return
    const prefixe = '      - url: '
    const url = lignes[i + 1] === '    servers:' ? lignes[i + 2] : undefined
    out.push({ chemin, serveur: url?.startsWith(prefixe) ? url.slice(prefixe.length) : null })
  })
  return out
}

/** Nom d'un paramètre : lettres, chiffres et `_` seulement. */
const NOM = /^[A-Za-z][A-Za-z0-9_]*$/

/** `{nom}` (contrat), `:nom` (mocks) ou `{}` (code de la PWA). */
function estParametre(segment: string): boolean {
  if (segment === '{}') return true
  if (segment.startsWith(':')) return NOM.test(segment.slice(1))
  return segment.startsWith('{') && segment.endsWith('}') && NOM.test(segment.slice(1, -1))
}

/**
 * Vrai si les deux chemins ont les mêmes segments, dans le même ordre. Un paramètre ne répond qu'à un paramètre ; tout autre
 * segment est comparé caractère pour caractère : aucun caractère n'a de sens particulier.
 */
export function memeChemin(a: string, b: string): boolean {
  const x = a.split('/')
  const y = b.split('/')
  return x.length === y.length && x.every((s, i) => {
    const t = y[i] ?? ''
    return estParametre(s) ? estParametre(t) : s === t
  })
}

/** Vrai si `chemin` est l'un des chemins donnés. */
export const connu = (chemins: readonly string[], chemin: string) => chemins.some((c) => memeChemin(c, chemin))
