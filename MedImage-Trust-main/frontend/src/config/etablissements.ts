/**
 * Établissements proposés à la connexion (paramètre tenant d'iam).
 *  - Builds mock et test : liste synthétique du dépôt (etablissements.synthetiques.json), jamais incluse dans le build
 *    de production (branche éliminée au build : import.meta.env.MODE est une constante).
 *  - Build de production : /etablissements.json, fourni au déploiement (scripts/deploy.sh, MIT_ETABLISSEMENTS_FILE),
 *    lu sans cookie ni cache, puis validé.
 */
export interface Etablissement {
  readonly id: string
  readonly libelle: string
}

/** Fichier servi par le site www en production. */
export const ETABLISSEMENTS_URL = '/etablissements.json'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const MAX_ENTRIES = 500
const MAX_LIBELLE = 120

/** Liste validée : 1 à 500 entrées, identifiant UUID canonique en minuscules, unique, libellé de 1 à 120 caractères. */
export function parseEtablissements(value: unknown): readonly Etablissement[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ENTRIES) {
    throw new Error('liste des établissements invalide')
  }
  const seen = new Set<string>()
  return value.map((e: unknown) => {
    const o = (e ?? {}) as { id?: unknown; libelle?: unknown }
    const { id, libelle } = o
    if (typeof id !== 'string' || !UUID.test(id) || seen.has(id)) throw new Error('identifiant d’établissement invalide')
    if (typeof libelle !== 'string') throw new Error('libellé d’établissement invalide')
    const l = libelle.trim()
    if (l.length === 0 || l.length > MAX_LIBELLE || /\p{Cc}/u.test(l)) throw new Error('libellé d’établissement invalide')
    seen.add(id)
    return { id, libelle: l }
  })
}

export async function loadEtablissements(): Promise<readonly Etablissement[]> {
  if (import.meta.env.MODE === 'mock' || import.meta.env.MODE === 'test') {
    const synthetic = await import('./etablissements.synthetiques.json')
    return parseEtablissements(synthetic.default)
  }
  const res = await fetch(ETABLISSEMENTS_URL, {
    cache: 'no-store',
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
  })
  if (!res.ok) throw new Error('liste des établissements indisponible')
  return parseEtablissements(await res.json())
}
