import { useId, useState } from 'react'
import type { Alerte, PageJournal, RegleAlerte } from '../api/types'
import { REGLES_ALERTE, formatDate } from '../ui/libelles'
import { MorePages } from '../ui/MorePages'
import { usePages } from '../ui/usePages'

const alertesDe = (p: PageJournal<Alerte>) => p.elements

/** CU10 : alertes, lecture seule : aucune action de modification (SEC09). */
export function Alerts() {
  const id = useId()
  const [regle, setRegle] = useState<RegleAlerte | ''>('')
  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Alertes</h1>
      <p className="hint">Consultation seule. La corrélation retrouve l’événement déclencheur dans le journal. Un même cas ne donne
        qu’une alerte par heure ; « Fois » compte ses répétitions.</p>
      <div className="field">
        <label htmlFor={`${id}-r`}>Règle</label>
        <select id={`${id}-r`} value={regle} onChange={(e) => setRegle(e.target.value as RegleAlerte | '')}>
          <option value="">Toutes</option>
          {(Object.keys(REGLES_ALERTE) as RegleAlerte[]).map((r) => (
            <option key={r} value={r}>
              {r} — {REGLES_ALERTE[r]}
            </option>
          ))}
        </select>
      </div>
      <AlertTable key={regle} filters={regle ? `regle=${regle}` : ''} />
    </section>
  )
}

function AlertTable({ filters }: { filters: string }) {
  const alertes = usePages('/alertes', alertesDe, 'api', filters)
  return (
    <>
      {alertes.rows.length > 0 && (
        <table>
          <caption>Alertes, la plus récente d’abord</caption>
          <thead>
            <tr>
              <th scope="col">Date (UTC)</th>
              <th scope="col">Règle</th>
              <th scope="col">Gravité</th>
              <th scope="col">Acteur (pseudonyme)</th>
              <th scope="col">Précision</th>
              <th scope="col">Fois</th>
              <th scope="col">Corrélation</th>
            </tr>
          </thead>
          <tbody>
            {alertes.rows.map((a) => (
              <tr key={a.id}>
                <td>{formatDate(a.horodatage)}</td>
                <td>
                  {a.regle} — {REGLES_ALERTE[a.regle] ?? ''}
                </td>
                <td>{a.gravite}</td>
                <td>{a.acteur ?? '—'}</td>
                <td>{a.detail ?? '—'}</td>
                <td>
                  {a.occurrences ?? '—'}
                  {a.derniereFois !== undefined && a.occurrences !== 1 && `, la dernière le ${formatDate(a.derniereFois)}`}
                </td>
                <td>
                  <code>{a.correlationId ?? '—'}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!alertes.loading && alertes.error === null && alertes.rows.length === 0 && <p>Aucune alerte.</p>}
      <MorePages pages={alertes} label="Afficher plus d’alertes" />
      <div className="actions">
        <button type="button" className="secondary" disabled={alertes.loading} onClick={alertes.reload}>
          Actualiser
        </button>
      </div>
    </>
  )
}
