import type { MotifNonMarquable } from './types'

/**
 * Règle d'une copie clinique non marquée, selon la cause (RM05) : ce que l'écran demande. Le serveur et la base décident
 * seuls. `permise` : attestation « aucun texte visible » ; `reglage` : réglage de l'établissement et motif ; `interdite` :
 * aucune copie. Cause absente ou inconnue : interdite.
 */
export type RegleCopie = 'permise' | 'reglage' | 'interdite'

const REGLES: Partial<Record<MotifNonMarquable, RegleCopie>> = {
  capacite_insuffisante: 'permise',
  marquage_impossible: 'permise',
  overlay_present: 'reglage',
  roi_insuffisante: 'reglage',
  roni_refusee: 'reglage',
  annotation_incrustee: 'reglage',
}

export function regleCopie(cause: string | undefined): RegleCopie {
  return cause !== undefined && Object.hasOwn(REGLES, cause) ? REGLES[cause as MotifNonMarquable]! : 'interdite'
}
