import { useId, useState } from 'react'
import type { Alerte, Page, RegleAlerte } from '../api/types'
import { ErrorNotice } from '../ui/ErrorNotice'
import { REGLES_ALERTE, formatDate } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'

/** CU10 : alertes A1 à A7, lecture seule : aucune action de modification (SEC09). */
export function Alerts() {
  const id = useId()
  const [regle, setRegle] = useState<RegleAlerte | ''>('')
  const [page, setPage] = useState(0)
  const q = new URLSearchParams({ page: String(page) })
  if (regle) q.set('regle', regle)
  const { state } = useApi<Page<Alerte>>(`/alertes?${q.toString()}`)
  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Alertes</h1>
      <p className="hint">Consultation seule.</p>
      <div className="field">
        <label htmlFor={`${id}-r`}>Règle</label>
        <select id={`${id}-r`} value={regle} onChange={(e) => { setRegle(e.target.value as RegleAlerte | ''); setPage(0) }}>
          <option value="">Toutes</option>
          {(Object.keys(REGLES_ALERTE) as RegleAlerte[]).map((r) => (
            <option key={r} value={r}>
              {r} — {REGLES_ALERTE[r]}
            </option>
          ))}
        </select>
      </div>
      {state.status === 'loading' && <Notice kind="operation">Chargement…</Notice>}
      {state.status === 'error' && <ErrorNotice error={state.error} />}
      {state.status === 'ok' && (
        <>
          {state.data.elements.length === 0 ? (
            <p>Aucune alerte.</p>
          ) : (
            <table>
              <caption>Alertes ({state.data.total})</caption>
              <thead>
                <tr>
                  <th scope="col">Date (UTC)</th>
                  <th scope="col">Règle</th>
                  <th scope="col">Gravité</th>
                  <th scope="col">Acteur (pseudonyme)</th>
                  <th scope="col">Corrélation</th>
                </tr>
              </thead>
              <tbody>
                {state.data.elements.map((a) => (
                  <tr key={a.id}>
                    <td>{formatDate(a.horodatage)}</td>
                    <td>
                      {a.regle} — {REGLES_ALERTE[a.regle] ?? ''}
                    </td>
                    <td>{a.gravite}</td>
                    <td>{a.acteur ?? '—'}</td>
                    <td>
                      <code>{a.correlationId ?? '—'}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <Pager page={page} total={state.data.total} size={state.data.elements.length} onPage={setPage} />
        </>
      )}
    </section>
  )
}

export function Pager(props: { page: number; total: number; size: number; onPage: (p: number) => void }) {
  const { page, total, size, onPage } = props
  return (
    <div className="actions">
      <button type="button" className="secondary" disabled={page === 0} onClick={() => onPage(page - 1)}>
        Page précédente
      </button>
      <span>Page {page + 1}</span>
      <button
        type="button"
        className="secondary"
        disabled={size === 0 || (page + 1) * Math.max(size, 1) >= total}
        onClick={() => onPage(page + 1)}
      >
        Page suivante
      </button>
    </div>
  )
}
