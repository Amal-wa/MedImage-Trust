import type { Emission, Image } from '../api/types'
import { ETAT_EMISSION, MOTIF_EMISSION } from '../ui/libelles'
import { Notice } from '../ui/Notice'

export function imageLabel(i: Image): string {
  return `${i.libelle ?? 'Sans description'} — ${i.modalite} ${i.colonnes} × ${i.lignes}`
}

/** Résultat d'une émission ou d'un export suivi jusqu'à son état final (SEC-R02). */
export function EmissionResult({ emission }: { emission: Emission }) {
  const motif = emission.motif ? ` Motif : ${MOTIF_EMISSION[emission.motif] ?? emission.motif}.` : ''
  if (emission.etat === 'emise') {
    return <Notice kind="resultat" testId="emission-result">{ETAT_EMISSION.emise}. La copie a été transmise.</Notice>
  }
  if (emission.etat === 'emise_degradee') {
    return (
      <Notice kind="avertissement" title="Copie émise en mode dégradé" testId="emission-result">
        La copie non marquée a été transmise. L’émission est journalisée et une alerte a été levée.
      </Notice>
    )
  }
  if (emission.etat === 'en_cours') return <Notice kind="operation">Émission en cours…</Notice>
  return (
    <Notice kind="erreur" title={ETAT_EMISSION[emission.etat]} testId="emission-result">
      {`L’émission n’a pas eu lieu.${motif}`}
    </Notice>
  )
}
