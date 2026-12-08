import { useId, useState, type FormEvent } from 'react'
import { apiJson } from '../api/client'
import type { EvenementAudit, Page } from '../api/types'
import { ErrorNotice } from '../ui/ErrorNotice'
import { formatDate } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'
import { Pager } from './Alerts'

/**
 * CU10 : journal d'audit chaîné, lecture seule (SEC09) : aucune modification ni suppression. La vérification de la
 * chaîne à la demande ne modifie aucune entrée.
 */
export function Journal() {
  const id = useId()
  const [type, setType] = useState('')
  const [filter, setFilter] = useState('')
  const [page, setPage] = useState(0)
  const [check, setCheck] = useState<{ valide: boolean; verifieeLe: string } | null>(null)
  const [checkError, setCheckError] = useState<unknown>(null)
  const q = new URLSearchParams({ page: String(page) })
  if (filter) q.set('type', filter)
  const { state } = useApi<Page<EvenementAudit>>(`/journal?${q.toString()}`)

  function onFilter(e: FormEvent) {
    e.preventDefault()
    setFilter(/^[A-Z_]{1,40}$/.test(type) ? type : '')
    setPage(0)
  }

  async function verify() {
    setCheckError(null)
    setCheck(null)
    try {
      setCheck(await apiJson('/journal/verification', { method: 'POST' }))
    } catch (e) {
      setCheckError(e)
    }
  }

  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Journal d’audit</h1>
      <p className="hint">Consultation seule.</p>
      <form onSubmit={onFilter} className="inline">
        <label htmlFor={`${id}-type`}>Type d’événement</label>
        <input
          id={`${id}-type`}
          value={type}
          placeholder="ex. LOGIN_FAILURE"
          onChange={(e) => setType(e.target.value.toUpperCase())}
        />
        <button type="submit" className="secondary">
          Filtrer
        </button>
      </form>
      <div className="actions">
        <button type="button" className="secondary" onClick={verify}>
          Vérifier l’intégrité de la chaîne
        </button>
      </div>
      {check && (
        <Notice kind={check.valide ? 'resultat' : 'erreur'} title={check.valide ? 'Chaîne intègre' : 'Chaîne rompue'}>
          Vérifiée le {formatDate(check.verifieeLe)}.
        </Notice>
      )}
      {checkError !== null && <ErrorNotice error={checkError} />}
      {state.status === 'loading' && <Notice kind="operation">Chargement…</Notice>}
      {state.status === 'error' && <ErrorNotice error={state.error} />}
      {state.status === 'ok' && (
        <>
          <table>
            <caption>Événements ({state.data.total})</caption>
            <thead>
              <tr>
                <th scope="col">Date (UTC)</th>
                <th scope="col">Type</th>
                <th scope="col">Acteur (pseudonyme)</th>
                <th scope="col">Ressource</th>
                <th scope="col">Résultat</th>
                <th scope="col">Corrélation</th>
              </tr>
            </thead>
            <tbody>
              {state.data.elements.map((ev) => (
                <tr key={ev.id}>
                  <td>{formatDate(ev.horodatage)}</td>
                  <td>{ev.type}</td>
                  <td>{ev.acteur ?? '—'}</td>
                  <td>
                    <code>{ev.ressource ?? '—'}</code>
                  </td>
                  <td>{ev.resultat}</td>
                  <td>
                    <code>{ev.correlationId ?? '—'}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pager page={page} total={state.data.total} size={state.data.elements.length} onPage={setPage} />
        </>
      )}
    </section>
  )
}
