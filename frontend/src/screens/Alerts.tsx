import { useId, useRef, useState } from 'react'
import { STATUTS, type Alerte, type PageJournal, type Qualification, type RegleAlerte, type StatutQualification } from '../api/types'
import { REGLES_ALERTE, STATUTS_QUALIFICATION, formatDate } from '../ui/libelles'
import { MorePages } from '../ui/MorePages'
import { usePages } from '../ui/usePages'
import { AlertQualification } from './AlertQualification'

const alertesDe = (p: PageJournal<Alerte>) => p.elements

/**
 * CU10 : alertes, à consulter, filtrer et qualifier (BF10). Le journal reste en lecture seule (SEC09) : une qualification
 * s'enregistre à part, et aucune action ne modifie ni ne supprime une alerte.
 */
export function Alerts() {
  const id = useId()
  const [regle, setRegle] = useState<RegleAlerte | ''>('')
  const [statut, setStatut] = useState<StatutQualification | 'aucun' | ''>('')
  const filters = new URLSearchParams({ ...(regle && { regle }), ...(statut && { statut }) }).toString()
  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Alertes</h1>
      <p>Les journaux ne peuvent pas être modifiés. Seules les qualifications sont enregistrées.</p>
      <p className="hint">La corrélation retrouve l’événement déclencheur dans le journal. Un même cas ne donne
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
      <div className="field">
        <label htmlFor={`${id}-q`}>Qualification</label>
        <select id={`${id}-q`} value={statut} onChange={(e) => setStatut(e.target.value as StatutQualification | 'aucun' | '')}>
          <option value="">Toutes</option>
          <option value="aucun">Non qualifiées</option>
          {STATUTS.map((s) => (
            <option key={s} value={s}>
              {STATUTS_QUALIFICATION[s]}
            </option>
          ))}
        </select>
      </div>
      <AlertTable key={filters} filters={filters} />
    </section>
  )
}

function AlertTable({ filters }: { filters: string }) {
  const alertes = usePages('/alertes', alertesDe, 'api', filters)
  const [choisie, setChoisie] = useState<Alerte | null>(null)
  const [annonce, setAnnonce] = useState('')
  const zone = useRef<HTMLDivElement>(null)

  function onDone(alerte: Alerte, q: Qualification) {
    setChoisie(null)
    setAnnonce(`Alerte n° ${alerte.id} qualifiée : ${STATUTS_QUALIFICATION[q.statut]}.`)
    zone.current?.focus() // le formulaire disparaît : le focus va au résultat
    alertes.reload()
  }

  return (
    <>
      <div ref={zone} tabIndex={-1} aria-live="polite" data-testid="annonce">
        {annonce && <p className="notice notice-resultat">{annonce}</p>}
      </div>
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
              <th scope="col">Qualification</th>
              <th scope="col">Action</th>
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
                <td>
                  <QualificationCell qualification={a.qualification} />
                </td>
                <td>
                  <button
                    type="button"
                    className="secondary"
                    aria-label={`Qualifier l’alerte n° ${a.id}`}
                    onClick={() => {
                      setAnnonce('')
                      setChoisie(a)
                    }}
                  >
                    Qualifier
                  </button>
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
      {choisie && (
        <AlertQualification
          key={choisie.id}
          alerte={choisie}
          onDone={(q) => onDone(choisie, q)}
          onCancel={() => setChoisie(null)}
        />
      )}
    </>
  )
}

/** Dernière qualification ; le commentaire, saisi librement, n'est affiché que comme texte. */
function QualificationCell({ qualification: q }: { qualification: Qualification | null }) {
  if (q === null) return <>Non qualifiée</>
  return (
    <>
      <strong>{STATUTS_QUALIFICATION[q.statut]}</strong>
      {q.commentaire !== null && <span className="free-text">{q.commentaire}</span>}
      <span className="hint">
        Par {q.auteur}, le {formatDate(q.horodatage)}
      </span>
    </>
  )
}
