import { apiPath, poll } from '../api/client'
import type { Emission } from '../api/types'
import { ETAT_EMISSION, MOTIF_EMISSION } from '../ui/libelles'
import { Notice } from '../ui/Notice'

/** Suit une émission un peu plus longtemps que le délai du serveur (5 min) : il rend toujours un état final avant. */
export function suivreEmission(id: string): Promise<Emission> {
  return poll<Emission>(apiPath`/emissions/${id}`, (e) => e.etat === 'en_cours', { intervalMs: 1000, maxAttempts: 320 })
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
